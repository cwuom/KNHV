#include "test_support.h"

#include "knhv_native_l2_guest.h"
#include "vmx_probe_backing_fixture.h"

#include <map>
#include <memory>

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr VmxProbeEptIdentity kIdentity{{123, 7, 0}, 19, 2};
constexpr u64 kPat = 0x0007040600070406ULL;

struct GuestFixture {
    VmxProbePayloadPage code{};
    VmxProbePayloadPage result{};
    std::unique_ptr<ProbeBackingFixture> backing =
        std::make_unique<ProbeBackingFixture>(kIdentity, code, result);
    VmxProbeGuestPageTables tables{};
    GuestAddressSpace space = PrepareVmxProbeGuestTables(tables);
    VmxProbeCapabilityObservation observation = backing->vmcs_observation;

    GuestFixture() {
        auto& sample = observation.sample;
        sample.cr0_fixed0 = 0x80000021ULL;
        sample.cr0_fixed1 = 0xFFFFFFFFULL;
        sample.cr4_fixed0 = 0x2000;
        sample.cr4_fixed1 = 0x003FFFFF;
        space.max_physical_address_bits = observation.address.physical_bits;
    }

    bool Build(NativeL2GuestPlan& plan, u64 rip = kNativeL2LaunchRip, u64 pat = kPat) const {
        return BuildNativeL2GuestPlan(observation, kIdentity, space, tables, rip, pat, plan);
    }
};

void CheckHardwareState(TestState& state) {
    GuestFixture fixture;
    NativeL2GuestPlan plan;
    const bool ready = fixture.Build(plan);
    std::map<u32, u64> fields;
    for (u32 index = 0; index < plan.count; ++index) fields[plan.fields[index].field] = plan.fields[index].value;
    Check(state, "native L2 plan supplies every private guest field exactly once",
          ready && plan.count == 54 && fields.size() == 54);
    Check(state, "native L2 CRs and flags are valid hardware state with machine checks enabled",
          ready && fields[kVmcsFieldGuestCr0] == 0x80010031ULL &&
              fields[kVmcsFieldGuestCr3] == 0x4000 && fields[kVmcsFieldGuestCr4] == 0x2060 &&
              fields[kVmcsFieldGuestRflags] == 2 && fields[kVmcsFieldGuestEfer] == 0xD00 &&
              fields[kVmcsFieldGuestRip] == 0x1000 && fields[kVmcsFieldGuestRsp] == 0x2FF0 &&
              fields[kVmcsFieldGuestDr7] == 0x400 && fields[kVmcsFieldGuestDebugctl] == 0 &&
              fields[kVmcsFieldGuestPat] == kPat);
    Check(state, "native L2 segment caches define a private IA32e supervisor payload",
          ready && fields[kVmcsFieldGuestCsSelector] == 8 && fields[kVmcsFieldGuestCsArBytes] == 0xA09B &&
              fields[kVmcsFieldGuestSsSelector] == 0x10 && fields[kVmcsFieldGuestSsArBytes] == 0xC093 &&
              fields[kVmcsFieldGuestTrSelector] == 0x18 && fields[kVmcsFieldGuestTrArBytes] == 0x8B &&
              fields[kVmcsFieldGuestTrLimit] == 0x67 && fields[kVmcsFieldGuestLdtrArBytes] == 0x10000 &&
              fields[kVmcsFieldGuestIdtrLimit] == 0 && fields[kVmcsFieldGuestVmcsLinkPointer] == ~u64{0});
    Check(state, "native backing walks use the exact CR state loaded into hardware",
          ready && plan.hardware_space.cr0 == 0x80010031ULL &&
              plan.hardware_space.cr4 == 0x2060 && plan.hardware_space.rflags == 2 &&
              VerifyVmxProbeGuestTranslations(plan.hardware_space, fixture.tables));
    NativeL2GuestPlan resume;
    const bool resumes = fixture.Build(resume, kNativeL2ResumeRip);
    bool resume_rip = false;
    for (u32 index = 0; index < resume.count; ++index) {
        if (resume.fields[index].field == kVmcsFieldGuestRip) resume_rip = resume.fields[index].value == 0x100C;
    }
    Check(state, "native L2 resume uses the second fixed payload entry", resumes && resume_rip);
}

void CheckRejectedStates(TestState& state) {
    GuestFixture fixture;
    const auto original = fixture.observation;
    NativeL2GuestPlan plan;
    const auto rejects = [&] {
        plan.count = 54;
        plan.fields[0].value = 123;
        const bool result = !fixture.Build(plan);
        return result && plan.count == 0 && plan.fields[0].value == 0;
    };
    fixture.observation.sample.cr4_fixed0 |= 1ULL << 12;
    const bool la57 = rejects();
    fixture.observation = original;
    fixture.observation.sample.cr4_fixed1 &= ~(1ULL << 6);
    const bool mce = rejects();
    fixture.observation = original;
    fixture.observation.sample.cr0_fixed1 &= ~(1ULL << 16);
    const bool wp = rejects();
    fixture.observation = original;
    fixture.observation.address.nx = VmxProbeNxState::Unsupported;
    const bool nx = rejects();
    fixture.observation = original;
    ++fixture.observation.sample.logical_index;
    const bool cpu = rejects();
    fixture.observation = original;
    ++fixture.observation.timer.generation;
    const bool generation = rejects();
    Check(state, "native L2 plan rejects incompatible fixed bits, NX, CPU and generation",
          la57 && mce && wp && nx && cpu && generation);

    fixture.observation = original;
    fixture.tables.entries[3][1] |= 2;
    const bool writable_code = rejects();
    fixture.space = PrepareVmxProbeGuestTables(fixture.tables);
    fixture.space.max_physical_address_bits = original.address.physical_bits;
    fixture.space.cr3 += 4096;
    const bool foreign_cr3 = rejects();
    fixture.space.cr3 -= 4096;
    Check(state, "native L2 plan refuses changed private page permissions and foreign CR3",
          writable_code && foreign_cr3);
    Check(state, "native L2 plan rejects arbitrary RIP and invalid PAT profiles",
          !fixture.Build(plan, 0x1001) && !fixture.Build(plan, kNativeL2LaunchRip, kPat | 0x80) &&
              !fixture.Build(plan, kNativeL2LaunchRip, kPat & ~0xFFULL));
}

}  // namespace

void RunNativeL2GuestContract(TestState& state) {
    CheckHardwareState(state);
    CheckRejectedStates(state);
}

}  // namespace knhv_tests
