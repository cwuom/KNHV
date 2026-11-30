#include "test_support.h"

#include "knhv_cpu_policy.h"
#include "knhv_hypervisor_cpuid.h"

namespace knhv_tests {
namespace {

knhv::CpuidPolicy MakeCpuidPolicy() {
    knhv::CpuidPolicy policy = {};
    policy.size = sizeof(policy);
    policy.version = knhv::kCpuPolicyContractVersion;
    policy.level = 1;
    policy.flags = knhv::kCpuidExposeVmx |
                   knhv::kCpuidExposeHypervisor |
                   knhv::kCpuidPreserveTopology |
                   knhv::kCpuidExposeInvariantTsc;
    policy.generation = 5;
    policy.max_basic_leaf = 0x1FU;
    policy.max_extended_leaf = 0x80000008U;
    policy.rule_count = 2;
    policy.rules[0].leaf = 1;
    policy.rules[0].eax_and = 0xFFFFFFFFU;
    policy.rules[0].ebx_and = 0xFFFFFFFFU;
    policy.rules[0].ecx_and = 0xFFFFFFFFU;
    policy.rules[0].edx_and = 0xFFFFFFFFU;
    policy.rules[1].leaf = 7;
    policy.rules[1].eax_and = 0xFFFFFFFFU;
    policy.rules[1].ebx_and = 0xFFFFFFFFU & ~(1U << 5);
    policy.rules[1].ecx_and = 0xFFFFFFFFU;
    policy.rules[1].edx_and = 0xFFFFFFFFU;
    policy.hypervisor_leaf = {0x40000010U, 0x4B4E4856U, 0x00000001U,
                              0x564D4F44U};
    return policy;
}

knhv::MsrRule MakeVirtualizedRule(std::uint32_t msr,
                                  std::uint64_t read_mask,
                                  std::uint64_t write_mask,
                                  std::uint64_t required_one) {
    knhv::MsrRule rule = {};
    rule.msr = msr;
    rule.read_action =
        static_cast<std::uint32_t>(knhv::MsrAction::Virtualized);
    rule.write_action =
        static_cast<std::uint32_t>(knhv::MsrAction::Virtualized);
    rule.read_mask = read_mask;
    rule.write_allowed_mask = write_mask;
    rule.write_required_one = required_one;
    return rule;
}

knhv::MsrPolicy MakeMsrPolicy() {
    knhv::MsrPolicy policy = {};
    policy.size = sizeof(policy);
    policy.version = knhv::kCpuPolicyContractVersion;
    policy.level = 2;
    policy.flags = knhv::kMsrPolicyAllowPassThrough |
                   knhv::kMsrPolicyAllowTsc | knhv::kMsrPolicyAllowPat;
    policy.generation = 5;
    policy.rule_count = 4;
    policy.rules[0] = MakeVirtualizedRule(knhv::kMsrIa32Tsc, ~0ULL,
                                          0x0000FFFFFFFFFFFFULL, 0);
    policy.rules[1] = MakeVirtualizedRule(knhv::kMsrIa32Pat, ~0ULL, ~0ULL, 0);
    policy.rules[2].msr = knhv::kMsrFsBase;
    policy.rules[2].read_action =
        static_cast<std::uint32_t>(knhv::MsrAction::PassThrough);
    policy.rules[2].write_action =
        static_cast<std::uint32_t>(knhv::MsrAction::PassThrough);
    policy.rules[3].msr = knhv::kMsrIa32Efer;
    policy.rules[3].read_action =
        static_cast<std::uint32_t>(knhv::MsrAction::Virtualized);
    policy.rules[3].write_action =
        static_cast<std::uint32_t>(knhv::MsrAction::InjectGeneralProtection);
    policy.rules[3].read_mask = 0xD01ULL;
    return policy;
}

void CheckCpuidPolicy(TestState& state) {
    knhv::CpuidPolicy policy = MakeCpuidPolicy();
    Check(state, "CPUID policy validates bounded unique rules",
          knhv::IsCpuidPolicyValid(&policy));
    const knhv::CpuidResult host = {0x000906E9U, 0, knhv::kCpuidLeaf1EcxVmx,
                                    0};
    knhv::CpuidResult guest = {};
    const knhv::CpuidResult max_leaf = {0xFFU, 0, 0, 0};
    Check(state, "CPUID policy clamps the advertised basic leaf",
          knhv::FilterCpuid(&policy, 0, 0, &max_leaf, &guest) &&
              guest.eax == policy.max_basic_leaf);
    Check(state, "CPUID policy preserves host VMX only when explicitly exposed",
          knhv::FilterCpuid(&policy, 1, 0, &host, &guest) &&
              (guest.ecx & knhv::kCpuidLeaf1EcxVmx) != 0 &&
              (guest.ecx & knhv::kCpuidLeaf1EcxHypervisor) != 0);
    policy.flags &= ~knhv::kCpuidExposeVmx;
    Check(state, "CPUID policy hides VMX from a guest profile",
          knhv::FilterCpuid(&policy, 1, 0, &host, &guest) &&
              (guest.ecx & knhv::kCpuidLeaf1EcxVmx) == 0);
    policy = MakeCpuidPolicy();
    const knhv::CpuidResult topology = {1, 2, 3, 4};
    Check(state, "CPUID policy preserves topology only in the native profile",
          knhv::FilterCpuid(&policy, 0xBU, 0, &topology, &guest) &&
              guest.eax == topology.eax);
    policy.flags &= ~knhv::kCpuidPreserveTopology;
    Check(state, "CPUID policy hides topology in an isolated profile",
          knhv::FilterCpuid(&policy, 0xBU, 0, &topology, &guest) &&
              guest.eax == 0 && guest.ebx == 0 && guest.ecx == 0 &&
              guest.edx == 0);
    policy = MakeCpuidPolicy();
    Check(state, "CPUID policy returns a controlled hypervisor leaf",
          knhv::FilterCpuid(&policy, 0x40000000U, 0, &host, &guest) &&
              guest.eax == policy.hypervisor_leaf.eax &&
              guest.ebx == policy.hypervisor_leaf.ebx);
    policy.rules[1].leaf = policy.rules[0].leaf;
    Check(state, "CPUID policy rejects duplicate leaf rules",
          !knhv::IsCpuidPolicyValid(&policy));
}

void CheckMsrPolicy(TestState& state) {
    knhv::MsrPolicy policy = MakeMsrPolicy();
    Check(state, "MSR policy validates explicit actions and masks",
          knhv::IsMsrPolicyValid(&policy));
    knhv::MsrDecision decision = {};
    Check(state, "virtualized TSC reads are masked by policy",
          knhv::EvaluateMsrAccess(&policy, knhv::kMsrIa32Tsc, false,
                                  ~0ULL, &decision) &&
              decision.status == static_cast<std::uint32_t>(
                                      knhv::MsrDecisionStatus::Success) &&
              decision.action == static_cast<std::uint32_t>(
                                      knhv::MsrAction::Virtualized) &&
              decision.value == ~0ULL);
    Check(state, "virtualized TSC writes reject bits outside the mask",
          knhv::EvaluateMsrAccess(&policy, knhv::kMsrIa32Tsc, true,
                                  1ULL << 60, &decision) &&
              decision.status == static_cast<std::uint32_t>(
                                      knhv::MsrDecisionStatus::InjectGeneralProtection));
    Check(state, "explicit safe MSR pass-through is preserved",
          knhv::EvaluateMsrAccess(&policy, knhv::kMsrFsBase, false, 0x1234,
                                  &decision) &&
              decision.action == static_cast<std::uint32_t>(
                                      knhv::MsrAction::PassThrough) &&
              decision.value == 0x1234);
    Check(state, "unknown MSRs inject general protection",
          knhv::EvaluateMsrAccess(&policy, 0xDEADU, false, 0, &decision) &&
              decision.action == static_cast<std::uint32_t>(
                                      knhv::MsrAction::InjectGeneralProtection));
    Check(state, "sensitive EFER writes remain blocked",
          knhv::EvaluateMsrAccess(&policy, knhv::kMsrIa32Efer, true, 0,
                                  &decision) &&
              decision.status == static_cast<std::uint32_t>(
                                      knhv::MsrDecisionStatus::InjectGeneralProtection));
    policy.rules[1].msr = policy.rules[0].msr;
    Check(state, "MSR policy rejects duplicate MSR rules",
          !knhv::IsMsrPolicyValid(&policy));
    policy = MakeMsrPolicy();
    policy.version = knhv::kCpuPolicyContractVersion + 1U;
    Check(state, "MSR policy rejects a future version",
          !knhv::IsMsrPolicyValid(&policy));
}

struct DiscoveryFixture {
    knhv::CpuidResult features{0, 0, 0x80000000U, 0};
    knhv::CpuidResult vendor{0x40000002U, 0x56484E4BU, 0x56484E4BU, 0x56484E4BU};
    knhv::CpuidResult interface_id{0x31234E4BU, 0, 0, 0};
    knhv::CpuidResult status{1, 24, 1, 0};
    knhv::CpuidResult engine{0x00010001U, 24, 0x89ABCDEFU, 0x12345678U};
    knhv::u32 reads = 0;
    knhv::u32 fail_leaf = 0;

    static bool Read(void* context, knhv::u32 leaf, knhv::u32 subleaf,
                     knhv::CpuidResult& result) {
        auto& fixture = *static_cast<DiscoveryFixture*>(context);
        ++fixture.reads;
        if (subleaf != 0 || leaf == fixture.fail_leaf) return false;
        switch (leaf) {
        case 1: result = fixture.features; return true;
        case 0x40000000U: result = fixture.vendor; return true;
        case 0x40000001U: result = fixture.interface_id; return true;
        case 0x40000002U: result = fixture.status; return true;
        case 0x40000003U: result = fixture.engine; return true;
        default: return false;
        }
    }

    knhv::KnhvHypervisorStatus Query(knhv::u32 cpu = 24) {
        return knhv::QueryKnhvHypervisorStatus(Read, this, cpu);
    }
};

void CheckNativeCpuidFeatures(TestState& state) {
    using namespace knhv;
    CpuidResult registers{1, 2, 0x23U, 4};
    Check(state, "physical VMX support does not advertise unavailable hardware nesting to L1",
          ApplyKnhvHypervisorCpuid(1, 0, 24, false, registers) &&
              registers.eax == 1 && registers.ebx == 2 &&
              registers.ecx == 0x03U && registers.edx == 4);
    bool native_flags_preserved = true;
    for (const u32 native_ecx : {0x7FFFFFFFU, 0xFFFFFFFFU, 0U, 0x80000000U}) {
        registers = {0x1234U, 0x5678U, native_ecx, 0x9ABCU};
        native_flags_preserved = native_flags_preserved &&
            ApplyKnhvHypervisorCpuid(1, 0, 24, true, registers, true, 7) &&
            registers.eax == 0x1234U && registers.ebx == 0x5678U &&
            registers.ecx == (native_ecx | 0x20U) && registers.edx == 0x9ABCU;
        registers = {0x1234U, 0x5678U, native_ecx, 0x9ABCU};
        native_flags_preserved = native_flags_preserved &&
            ApplyKnhvHypervisorCpuid(1, 0, 24, true, registers, false, 7) &&
            registers.eax == 0x1234U && registers.ebx == 0x5678U &&
            registers.ecx == (native_ecx & 0xFFFFFFDFU) && registers.edx == 0x9ABCU;
    }
    Check(state, "native flags including an existing hypervisor bit survive engine publication",
          native_flags_preserved);
    registers = {1, 2, 0x23U, 4};
    Check(state, "availability without a published generation keeps guest VMX disabled",
          ApplyKnhvHypervisorCpuid(1, 0, 24, true, registers, true, 0) &&
              registers.ecx == 3);
    const struct { bool available; u64 generation; bool passes; } cases[] = {
        {false, 0, false}, {false, 7, false}, {true, 0, false}, {true, 7, true}};
    bool unchanged_l1_prerequisites = true;
    for (const auto& item : cases) {
        registers = {1, 2, 0x23U, 4};
        ApplyKnhvHypervisorCpuid(1, 0, 24, true, registers,
                                item.available, item.generation);
        const bool passes = (registers.ecx & 0x20U) != 0 &&
                            (registers.ecx & 0x80000000U) == 0;
        unchanged_l1_prerequisites = unchanged_l1_prerequisites && passes == item.passes;
    }
    Check(state, "the unchanged repository L1 CPUID prerequisites pass only a published engine",
          unchanged_l1_prerequisites);
}

void CheckNativeCpuidLeaves(TestState& state) {
    using namespace knhv;
    CpuidResult registers{};
    Check(state, "native discovery identifies KNHV without claiming the Microsoft interface",
          ApplyKnhvHypervisorCpuid(0x40000000U, 0, 24, false, registers) &&
              registers.eax == 0x40000003U && registers.ebx == 0x56484E4BU &&
              registers.ecx == 0x56484E4BU && registers.edx == 0x56484E4BU &&
              ApplyKnhvHypervisorCpuid(0x40000001U, 0, 24, false, registers) &&
              registers.eax == 0x31234E4BU && registers.ebx == 0 &&
              registers.ecx == 0 && registers.edx == 0);
    Check(state, "a CPU without VMCS02 verification advertises no optional capabilities",
          ApplyKnhvHypervisorCpuid(0x40000002U, 0, 24, false, registers) &&
              registers.eax == 1 && registers.ebx == 24 &&
              registers.ecx == 0 && registers.edx == 0);
    Check(state, "VMCS02 verification is local to the queried CPU and claims only that step",
          ApplyKnhvHypervisorCpuid(0x40000002U, 0, 25, true, registers) &&
              registers.eax == 1 && registers.ebx == 25 &&
              registers.ecx == 1 && registers.edx == 0);
    Check(state, "undefined KNHV leaves and subleaves do not leak native alias results",
          ApplyKnhvHypervisorCpuid(0x40000004U, 0, 24, true, registers) &&
              registers.eax == 0 && registers.ebx == 0 && registers.ecx == 0 && registers.edx == 0 &&
              ApplyKnhvHypervisorCpuid(0x40000002U, 1, 24, true, registers) &&
              registers.eax == 0 && registers.ebx == 0 && registers.ecx == 0 && registers.edx == 0);
    registers = {1, 2, 3, 4};
    Check(state, "ordinary CPU leaves are preserved by native discovery",
          !ApplyKnhvHypervisorCpuid(7, 0, 24, true, registers) &&
              registers.eax == 1 && registers.ebx == 2 && registers.ecx == 3 && registers.edx == 4);
}

void CheckNativeEnginePublication(TestState& state) {
    using namespace knhv;
    CpuidResult registers{};
    Check(state, "engine availability publishes a CPU-bound full-width generation",
          ApplyKnhvHypervisorCpuid(0x40000003U, 0, 25, false, registers,
                                   true, 0x1234567889ABCDEFULL) &&
              registers.eax == 0x00010001U && registers.ebx == 25 &&
              registers.ecx == 0x89ABCDEFU && registers.edx == 0x12345678U);
    bool no_unpublished_generation = true;
    const struct { bool available; u64 generation; } cases[] = {
        {false, 0}, {false, 0x1234567889ABCDEFULL}, {true, 0}};
    for (const auto& item : cases) {
        no_unpublished_generation = no_unpublished_generation &&
            ApplyKnhvHypervisorCpuid(0x40000003U, 0, 24, true, registers,
                                     item.available, item.generation) &&
            registers.eax == 1 && registers.ebx == 24 &&
            registers.ecx == 0 && registers.edx == 0;
    }
    Check(state, "an unavailable engine has no grant or stale generation",
          no_unpublished_generation);
    Check(state, "undefined engine subleaves return zero even when available",
          ApplyKnhvHypervisorCpuid(0x40000003U, 1, 24, true, registers, true, 7) &&
              registers.eax == 0 && registers.ebx == 0 &&
              registers.ecx == 0 && registers.edx == 0);
    Check(state, "VMCS02 selection status does not imply or depend on engine availability",
          ApplyKnhvHypervisorCpuid(0x40000002U, 0, 24, false, registers, true, 7) &&
              registers.eax == 1 && registers.ebx == 24 &&
              registers.ecx == 0 && registers.edx == 0);
}

void CheckNativeCpuidDiscovery(TestState& state) {
    using namespace knhv;
    DiscoveryFixture fixture;
    const auto ready = fixture.Query();
    Check(state, "old KNHV interfaces remain discoverable without an engine availability claim",
          ready.state == KnhvDiscoveryState::Present && ready.status.ebx == 24 &&
              ready.status.ecx == 1 && fixture.reads == 4 &&
              !ready.nested_engine_available && ready.nested_engine_generation == 0);
    fixture = {};
    fixture.status.ecx = 0;
    Check(state, "KNHV remains discoverable without guest VMX or VMCS02 verification",
          fixture.Query().state == KnhvDiscoveryState::Present && fixture.reads == 4);
    fixture = {};
    fixture.features.ecx = 0;
    Check(state, "the private KNHV interface is discoverable with a native zero hypervisor bit",
          fixture.Query().state == KnhvDiscoveryState::Present && fixture.reads == 4);
    fixture = {};
    fixture.features.ecx = 0;
    fixture.vendor = {0x16, 0, 0, 0};
    Check(state, "a bare-metal CPUID alias is absent after an exact private vendor query",
          fixture.Query().state == KnhvDiscoveryState::Absent && fixture.reads == 2);
    fixture = {};
    fixture.vendor = {0x4000000AU, 0x7263694DU, 0x666F736FU, 0x76482074U};
    Check(state, "another hypervisor is reported without querying its interface or KNHV status",
          fixture.Query().state == KnhvDiscoveryState::OtherHypervisor && fixture.reads == 2);
}

void CheckNativeCpuidStatusValidation(TestState& state) {
    using namespace knhv;
    DiscoveryFixture fixture;
    fixture = {};
    fixture.interface_id.eax = 0x31237648U;
    Check(state, "a KNHV vendor string cannot substitute for the KNHV interface signature",
          fixture.Query().state == KnhvDiscoveryState::UnsupportedInterface && fixture.reads == 3);
    fixture = {};
    fixture.vendor.eax = 0x40000001U;
    Check(state, "a missing status leaf is rejected without querying beyond the advertised range",
          fixture.Query().state == KnhvDiscoveryState::UnsupportedInterface && fixture.reads == 3);
    fixture = {};
    fixture.status.ebx = 25;
    Check(state, "a different CPU status cannot establish coverage for the requested CPU",
          fixture.Query().state == KnhvDiscoveryState::InvalidStatus);
    fixture = {};
    fixture.status.ecx = 2;
    Check(state, "unknown capability bits cannot become a hardware L2 readiness claim",
          fixture.Query().state == KnhvDiscoveryState::InvalidStatus);
    fixture = {};
    fixture.status.eax = 2;
    Check(state, "a future status layout is not decoded as the current interface",
          fixture.Query().state == KnhvDiscoveryState::InvalidStatus);
    fixture = {};
    fixture.status.edx = 1;
    Check(state, "reserved status fields must be zero",
          fixture.Query().state == KnhvDiscoveryState::InvalidStatus);
    bool read_failures_rejected = true;
    for (const u32 leaf : {1U, 0x40000000U, 0x40000001U, 0x40000002U}) {
        fixture = {};
        fixture.fail_leaf = leaf;
        read_failures_rejected = read_failures_rejected &&
            fixture.Query().state == KnhvDiscoveryState::ReadFailed;
    }
    Check(state, "a failed CPUID sample never establishes discovery",
          read_failures_rejected &&
              QueryKnhvHypervisorStatus(nullptr, nullptr, 24).state == KnhvDiscoveryState::ReadFailed);
}

void CheckNativeEngineDiscovery(TestState& state) {
    using namespace knhv;
    DiscoveryFixture fixture;
    fixture.vendor.eax = 0x40000003U;
    fixture.features.ecx = 0x20;
    fixture.status.ecx = 0;
    const auto ready = fixture.Query();
    Check(state, "engine discovery decodes availability and a 64-bit generation independently",
          ready.state == KnhvDiscoveryState::Present && ready.nested_engine_available &&
              ready.nested_engine_generation == 0x1234567889ABCDEFULL &&
              ready.status.ecx == 0 && fixture.reads == 5);
    fixture.engine = {1, 24, 0, 0};
    const auto unavailable = fixture.Query();
    Check(state, "a valid unadvertised engine remains a present KNHV interface",
          unavailable.state == KnhvDiscoveryState::Present &&
              !unavailable.nested_engine_available && unavailable.nested_engine_generation == 0);
    fixture.fail_leaf = 0x40000003U;
    Check(state, "an advertised engine leaf must be readable",
          fixture.Query().state == KnhvDiscoveryState::ReadFailed);
}

void CheckNativeEngineValidation(TestState& state) {
    using namespace knhv;
    const CpuidResult malformed[] = {
        {0x00010002U, 24, 1, 0}, {0x00030001U, 24, 1, 0},
        {0x00010001U, 25, 1, 0}, {0x00010001U, 24, 0, 0},
        {1, 24, 1, 0}, {1, 24, 0, 1}};
    bool malformed_rejected = true;
    for (const auto& engine : malformed) {
        DiscoveryFixture fixture;
        fixture.vendor.eax = 0x40000003U;
        fixture.engine = engine;
        const auto result = fixture.Query();
        malformed_rejected = malformed_rejected &&
            result.state == KnhvDiscoveryState::InvalidStatus &&
            !result.nested_engine_available && result.nested_engine_generation == 0;
    }
    Check(state, "engine discovery rejects unknown flags version CPU and inconsistent generations",
          malformed_rejected);
}

}  // namespace

void RunCpuPolicyModelContract(TestState& state) {
    CheckCpuidPolicy(state);
    CheckMsrPolicy(state);
    CheckNativeCpuidFeatures(state);
    CheckNativeCpuidLeaves(state);
    CheckNativeEnginePublication(state);
    CheckNativeCpuidDiscovery(state);
    CheckNativeCpuidStatusValidation(state);
    CheckNativeEngineDiscovery(state);
    CheckNativeEngineValidation(state);
}

}  // namespace knhv_tests
