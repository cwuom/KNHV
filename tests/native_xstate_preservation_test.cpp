#include "test_support.h"
#include "knhv_xstate_preservation.h"

#include <array>

namespace knhv_tests {
namespace {
using namespace knhv;
using Status = XstatePreservationStatus;
using Format = XstatePreservationFormat;

struct Fixture {
    u64 user = 0x207, supervisor = 0x19900;
    u32 features = 0xF;
    std::array<CpuidResult, 63> components{};
    Fixture() {
        components[2] = {256, 576, 0, 0};
        components[8] = {128, 0, 1, 0};
        components[9] = {8, 2688, 0, 0};
        components[11] = {16, 0, 1, 0};
        components[12] = {24, 0, 1, 0};
        components[15] = {808, 0, 3, 0};
        components[16] = {8, 0, 1, 0};
    }
    static bool Read(void* context, u32 leaf, u32 subleaf, CpuidResult& value) {
        auto& self = *static_cast<Fixture*>(context);
        value = {};
        if (leaf == 0 && subleaf == 0) { value.eax = 0xD; return true; }
        if (leaf != 0xD || subleaf >= 63) return false;
        if (subleaf == 0) value = {static_cast<u32>(self.user), 832, 2696, static_cast<u32>(self.user >> 32)};
        else if (subleaf == 1) value = {self.features, 976, static_cast<u32>(self.supervisor),
                                      static_cast<u32>(self.supervisor >> 32)};
        else value = self.components[subleaf];
        return true;
    }
};

XstateCapabilities Capabilities() {
    Fixture fixture;
    XstateCapabilities caps{};
    CaptureXstateCapabilities(Fixture::Read, &fixture, caps);
    return caps;
}
XstatePreservationRequest Request() {
    return {Format::Xsaves, 7, 0x900, 832, 976, 4096, false, true};
}
bool Empty(const XstatePreservationPlan& plan) {
    return !plan.ready && plan.format == Format::Fxsave && plan.host_user == 0 &&
        plan.host_supervisor == 0 && plan.user == 0 && plan.supervisor == 0 && plan.image_bytes == 0 &&
        plan.native_layout.standard_bytes == 0 && plan.native_layout.compacted_bytes == 0 &&
        plan.private_layout.standard_bytes == 0 && plan.private_layout.compacted_bytes == 0;
}
void Failure(TestState& state, const char* name, const XstateCapabilities& caps,
             const XstatePreservationRequest& request, Status expected) {
    XstatePreservationPlan plan{};
    plan.ready = true; plan.user = 7; plan.image_bytes = 976;
    Check(state, name, BuildXstatePreservationPlan(caps, request, plan) == expected && Empty(plan));
}

void CheckPrivateImage(TestState& state) {
    const auto caps = Capabilities();
    auto request = Request();
    XstatePreservationPlan plan{};
    Check(state, "the private compacted image covers every physical user component while preserving H independently",
        BuildXstatePreservationPlan(caps, request, plan) == Status::Success && plan.ready &&
        plan.host_user == 7 && plan.user == 0x207 && plan.host_supervisor == 0x900 && plan.supervisor == 0x900 &&
        plan.native_layout.standard_bytes == 832 && plan.native_layout.compacted_bytes == 976 &&
        plan.private_layout.standard_bytes == 2696 && plan.private_layout.compacted_bytes == 984 && plan.image_bytes == 984);
    request.format = Format::Xsave; request.host_supervisor = 0; request.native_compacted_bytes = 832;
    Check(state, "an ordinary XSAVE image uses the private standard extent rather than native H size",
        BuildXstatePreservationPlan(caps, request, plan) == Status::Success && plan.user == 0x207 &&
        plan.supervisor == 0 && plan.image_bytes == 2696 && plan.native_layout.standard_bytes == 832);
    auto xsavec = caps; xsavec.instruction_features = 2;
    Check(state, "native D1 uses XSAVEC capability even when the selected private format is ordinary XSAVE",
        BuildXstatePreservationPlan(xsavec, request, plan) == Status::Success && plan.image_bytes == 2696);
    xsavec.instruction_features = 0; request.native_compacted_bytes = 0;
    Check(state, "native D1 is zero when neither compacted instruction family is supported",
        BuildXstatePreservationPlan(xsavec, request, plan) == Status::Success && plan.image_bytes == 2696);
    request = Request(); request.host_pke = true;
    Check(state, "host PKE does not require H PKRU when physical PKU and private P preserve it",
        BuildXstatePreservationPlan(caps, request, plan) == Status::Success && plan.host_user == 7 && plan.user == 0x207);
    request.pku_supported = false;
    Failure(state, "host PKE without physical PKU is rejected without a partial private contract",
            caps, request, Status::InvalidHostSelection);
    auto no_pkru = caps; no_pkru.user_supported = 7; request.pku_supported = true;
    Failure(state, "host PKE cannot be admitted without PKRU in the full private image",
            no_pkru, request, Status::InvalidHostSelection);
    Fixture high;
    high.user |= 1ULL << 40; high.components[40] = {48, 4096, 2, 0};
    XstateCapabilities high_caps{};
    const bool captured = CaptureXstateCapabilities(Fixture::Read, &high, high_caps) == XstateStatus::Success;
    request = Request();
    Check(state, "a high physical user component is included in P rather than silently reduced to H",
        captured && BuildXstatePreservationPlan(high_caps, request, plan) == Status::Success &&
        plan.user == high.user && plan.host_user == 7 && plan.image_bytes == 1072);
    request = Request(); request.host_user = 1;
    request.native_standard_bytes = 576; request.native_compacted_bytes = 720;
    const bool host_one = BuildXstatePreservationPlan(caps, request, plan) == Status::Success;
    Check(state, "native H may omit SSE because full private P preserves the root compiler state",
        host_one && plan.host_user == 1 && plan.user == 0x207 && plan.image_bytes == 984 &&
        plan.native_layout.standard_bytes == 576 && plan.native_layout.compacted_bytes == 720);
    Check(state, "each CPU may match a sealed H1 plan while saving under the full P207 image",
        host_one && ValidateXstatePreservationCpu(caps, plan, caps, request) == Status::Success);
    request.format = Format::Xsave; request.host_supervisor = 0; request.native_compacted_bytes = 576;
    Check(state, "an ordinary XSAVE contract also separates native H1 size from the full private standard image",
        BuildXstatePreservationPlan(caps, request, plan) == Status::Success && plan.host_user == 1 &&
        plan.native_layout.standard_bytes == 576 && plan.user == 0x207 && plan.image_bytes == 2696);
    auto missing_sse = caps; missing_sse.user_supported = 1;
    Failure(state, "private P must still preserve SSE even when native H omits it",
        missing_sse, request, Status::InvalidCapabilities);
    request = Request();
    Check(state, "rebuilding a private plan for a new host selector does not retain the previous H1 snapshot",
        BuildXstatePreservationPlan(caps, request, plan) == Status::Success && plan.host_user == 7 &&
        plan.native_layout.standard_bytes == 832 && plan.native_layout.compacted_bytes == 976 &&
        plan.user == 0x207 && plan.image_bytes == 984);
}

void CheckFailures(TestState& state) {
    const auto caps = Capabilities();
    auto request = Request();
    request.capacity = 983;
    Failure(state, "a private compacted frame that is one byte too small fails before publication",
            caps, request, Status::CapacityExceeded);
    request.capacity = 984;
    XstatePreservationPlan plan{};
    Check(state, "the exact private compacted capacity is accepted",
        BuildXstatePreservationPlan(caps, request, plan) == Status::Success && plan.image_bytes == 984);
    request.format = Format::Xsave; request.host_supervisor = 0; request.native_compacted_bytes = 832;
    request.capacity = 2695;
    Failure(state, "a standard private frame is not sized from native H EBX",
            caps, request, Status::CapacityExceeded);
    request.capacity = 2696;
    Check(state, "the exact private standard capacity is accepted",
        BuildXstatePreservationPlan(caps, request, plan) == Status::Success && plan.image_bytes == 2696);
    for (u32 fault = 0; fault < 9; ++fault) {
        auto broken = caps;
        request = Request();
        switch (fault) {
            case 0: broken.ready = false; break;
            case 1: broken.components[9].size = 0; break;
            case 2: broken.components[9].flags = 1; break;
            case 3: broken.user_supported |= 1ULL << 63; break;
            case 4: request.host_user = 0; break;
            case 5: request.host_user = 5; break;
            case 6: request.host_user |= 1ULL << 40; break;
            case 7: request.native_standard_bytes = 2696; break;
            case 8: request.native_compacted_bytes = 984; break;
        }
        const auto expected = fault < 4 ? Status::InvalidCapabilities :
            fault < 7 ? Status::InvalidHostSelection : Status::NativeSizeMismatch;
        Failure(state, "invalid cache native selectors and native measured sizes cannot publish private state",
                broken, request, expected);
    }
    request = Request(); request.format = Format::Xsave;
    Failure(state, "ordinary XSAVE cannot preserve a nonzero host supervisor selector",
            caps, request, Status::UnsupportedSupervisor);
    auto no_xsaves = caps; no_xsaves.instruction_features &= ~8U;
    request = Request();
    Failure(state, "an XSAVES private format requires the physical instruction capability",
            no_xsaves, request, Status::InvalidCapabilities);
    request.format = static_cast<Format>(99);
    Failure(state, "unknown private preservation formats are rejected",
            caps, request, Status::InvalidInput);
    auto xfd = caps; xfd.components[9].flags |= 4;
    request = Request();
    Failure(state, "XFD eligibility in P outside H requires a runtime protocol rather than an H fallback",
            xfd, request, Status::XfdProtocolRequired);
    xfd = caps; xfd.components[2].flags |= 4;
    Failure(state, "XFD eligibility inside H also prevents publishing an unimplemented protocol",
            xfd, request, Status::XfdProtocolRequired);
    Check(state, "private preservation failures have distinct readable capacity and XFD diagnostics",
        std::string_view(XstatePreservationStatusName(Status::CapacityExceeded)) == "capacity-exceeded" &&
        std::string_view(XstatePreservationStatusName(Status::XfdProtocolRequired)) == "xfd-protocol-required");
}

void CheckPerCpu(TestState& state) {
    const auto sealed = Capabilities();
    const auto request = Request();
    XstatePreservationPlan plan{};
    const bool built = BuildXstatePreservationPlan(sealed, request, plan) == Status::Success;
    Check(state, "each CPU accepts the sealed full private preservation descriptors",
        built && ValidateXstatePreservationCpu(sealed, plan, sealed, request) == Status::Success);
    auto too_small = request; too_small.capacity = 983;
    Check(state, "a CPU capacity shortfall does not misclassify the valid sealed plan as invalid input",
        built && ValidateXstatePreservationCpu(sealed, plan, sealed, too_small) == Status::CapacityExceeded);
    auto local = sealed;
    local.components[8].size += 8; local.components[11].size -= 8;
    Check(state, "same-size native and private images do not hide different per-CPU component sizes",
        built && ValidateXstatePreservationCpu(sealed, plan, local, request) == Status::IncompatibleLayout);
    local = sealed; local.components[2].flags |= 2;
    Check(state, "same total bytes do not hide different per-CPU alignment requirements",
        built && ValidateXstatePreservationCpu(sealed, plan, local, request) == Status::IncompatibleLayout);
    local = sealed; local.components[9].standard_offset += 64;
    Check(state, "private user standard offsets are compared even for a compacted image",
        built && ValidateXstatePreservationCpu(sealed, plan, local, request) == Status::IncompatibleLayout);
    local = sealed; local.user_supported |= 1ULL << 40; local.components[40] = {48, 4096, 2};
    Check(state, "a CPU with extra physical user components cannot silently use the smaller bootstrap P",
        built && ValidateXstatePreservationCpu(sealed, plan, local, request) == Status::IncompatibleLayout);
    auto changed_host = request; changed_host.host_user = 3;
    changed_host.native_standard_bytes = 576; changed_host.native_compacted_bytes = 720;
    Check(state, "the per-CPU host selector remains equal to bootstrap H even when P is shared",
        built && ValidateXstatePreservationCpu(sealed, plan, sealed, changed_host) == Status::IncompatibleLayout);
    plan.ready = false;
    Check(state, "an unpublished bootstrap plan cannot authorize another CPU",
        ValidateXstatePreservationCpu(sealed, plan, sealed, request) == Status::InvalidInput);
}

void CheckFxsave(TestState& state) {
    XstateCapabilities unavailable{};
    XstatePreservationRequest request{};
    request.capacity = 512;
    XstatePreservationPlan plan{};
    const bool built = BuildXstatePreservationPlan(unavailable, request, plan) == Status::Success;
    Check(state, "legacy FX preservation needs no XCR0 XSS or CPUID descriptor cache",
        built && plan.ready && plan.image_bytes == 512 && plan.user == 0 && plan.supervisor == 0 &&
        plan.host_user == 0 && plan.host_supervisor == 0);
    Check(state, "legacy per-CPU validation never requires XSTATE cache readiness",
        built && ValidateXstatePreservationCpu(unavailable, plan, unavailable, request) == Status::Success);
    request.capacity = 511;
    Check(state, "legacy CPU capacity is checked separately from sealed plan validity",
        built && ValidateXstatePreservationCpu(unavailable, plan, unavailable, request) == Status::CapacityExceeded);
    Failure(state, "legacy FX preservation still enforces its fixed 512-byte capacity",
        unavailable, request, Status::CapacityExceeded);
}
}  // namespace

void RunNativeXstatePreservationContract(TestState& state) {
    CheckPrivateImage(state);
    CheckFailures(state);
    CheckPerCpu(state);
    CheckFxsave(state);
}
}  // namespace knhv_tests
