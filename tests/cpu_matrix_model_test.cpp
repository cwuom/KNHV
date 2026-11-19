#include "test_support.h"

#include "cpu_matrix_topology.h"
#include "knhv_cpu_matrix.h"

namespace knhv_tests {
namespace {

knhv::CpuMatrixSample MakeSample(std::uint32_t index,
                                 std::uint64_t features) {
    knhv::CpuMatrixSample sample = {};
    sample.size = sizeof(sample);
    sample.version = knhv::kCpuMatrixContractVersion;
    sample.logical_index = index;
    sample.processor_group = 0;
    sample.processor_number = index;
    sample.status = knhv::kCpuMatrixSampleCollected;
    sample.feature_flags = features;
    sample.max_basic_leaf = 0x1FU;
    sample.max_extended_leaf = 0x80000008U;
    sample.leaf7_max_subleaf = 2;
    sample.physical_address_bits = 48;
    sample.linear_address_bits = 57;
    sample.vendor_ebx = 0x756E6547U;
    sample.vendor_ecx = 0x6C65746EU;
    sample.vendor_edx = 0x49656E69U;
    sample.hypervisor_ebx = 0;
    sample.hypervisor_ecx = 0;
    sample.hypervisor_edx = 0;
    sample.leaf1_ecx = (features & knhv::kCpuMatrixFeatureVmx) != 0 ? 1U << 5U : 0U;
    sample.leaf1_edx = 0;
    sample.leaf7_ebx = 0;
    sample.leaf7_ecx = 0;
    sample.leaf7_edx = 0;
    sample.extended_leaf7_edx =
        (features & knhv::kCpuMatrixFeatureInvariantTsc) != 0 ? 1U << 8U : 0U;
    sample.extended_leaf8_eax = 0;
    return sample;
}

void CheckSampleValidation(TestState& state) {
    auto sample = MakeSample(
        0, knhv::kCpuMatrixFeatureVmx |
            knhv::kCpuMatrixFeatureInvariantTsc);
    Check(state, "CPU matrix accepts a collected sample",
          knhv::IsCpuMatrixSampleValid(&sample) &&
              knhv::IsCpuMatrixSampleUsable(&sample));
    auto missing_vmx = sample;
    missing_vmx.leaf1_ecx &= ~(1U << 5U);
    Check(state, "CPU VMX readiness requires the captured CPUID support bit",
          !knhv::IsCpuMatrixSampleValid(&missing_vmx));
    auto missing_tsc = sample;
    missing_tsc.extended_leaf7_edx &= ~(1U << 8U);
    Check(state, "CPU invariant TSC readiness requires the captured CPUID support bit",
          !knhv::IsCpuMatrixSampleValid(&missing_tsc));
    auto absent_extended_leaf = sample;
    absent_extended_leaf.max_extended_leaf = 0x80000006U;
    Check(state, "CPU invariant TSC readiness requires the extended leaf to be available",
          !knhv::IsCpuMatrixSampleValid(&absent_extended_leaf));
    auto understated = sample;
    understated.feature_flags = 0;
    Check(state, "CPU readiness flags cannot drop features present in the raw sample",
          !knhv::IsCpuMatrixSampleValid(&understated));
    auto null_sample = sample;
    null_sample.status = knhv::kCpuMatrixSampleAffinityFailed;
    Check(state, "CPU matrix keeps affinity failures structurally valid",
          knhv::IsCpuMatrixSampleValid(&null_sample) &&
              !knhv::IsCpuMatrixSampleUsable(&null_sample));
    auto contradictory_status = sample;
    contradictory_status.status |= knhv::kCpuMatrixSampleMigrated;
    Check(state, "CPU matrix rejects contradictory sample status flags",
          !knhv::IsCpuMatrixSampleValid(&contradictory_status));
    auto unknown_feature = sample;
    unknown_feature.feature_flags |= 1ULL << 63;
    Check(state, "CPU matrix rejects unknown feature bits",
          !knhv::IsCpuMatrixSampleValid(&unknown_feature));
    auto bad_index = sample;
    bad_index.logical_index = knhv::kCpuMatrixMaxProcessors;
    Check(state, "CPU matrix rejects an out of range logical index",
          !knhv::IsCpuMatrixSampleValid(&bad_index));
}

void CheckSummaryStates(TestState& state) {
    knhv::CpuMatrixSample samples[2] = {
        MakeSample(0, knhv::kCpuMatrixFeatureVmx |
                          knhv::kCpuMatrixFeatureInvariantTsc),
        MakeSample(1, knhv::kCpuMatrixFeatureVmx |
                          knhv::kCpuMatrixFeatureInvariantTsc)};
    knhv::CpuMatrixSummary summary = {};
    Check(state, "CPU matrix builds a uniform complete summary",
          knhv::BuildCpuMatrixSummary(samples, 2, 2, &summary) &&
              summary.state == static_cast<std::uint32_t>(
                  knhv::CpuMatrixState::CompleteUniform) &&
              knhv::IsCpuMatrixUniform(
                  &summary, knhv::kCpuMatrixFeatureVmx |
                                knhv::kCpuMatrixFeatureInvariantTsc));
    samples[1].feature_flags |= knhv::kCpuMatrixFeatureInvpcid;
    Check(state, "CPU matrix reports mixed feature capabilities",
          knhv::BuildCpuMatrixSummary(samples, 2, 2, &summary) &&
              summary.state == static_cast<std::uint32_t>(
                  knhv::CpuMatrixState::CompleteMixed) &&
              !knhv::IsCpuMatrixUniform(&summary, 0));
    samples[1].status = knhv::kCpuMatrixSampleMigrated;
    Check(state, "CPU matrix reports an incomplete sample set",
          knhv::BuildCpuMatrixSummary(samples, 2, 2, &summary) &&
              summary.state == static_cast<std::uint32_t>(
                  knhv::CpuMatrixState::Incomplete) &&
              summary.invalid_count == 1);
    samples[1] = samples[0];
    samples[1].logical_index = 1;
    Check(state, "CPU matrix rejects duplicate processor coordinates",
          !knhv::BuildCpuMatrixSummary(samples, 2, 2, &summary));
    Check(state, "CPU matrix reports an empty expected set",
          knhv::BuildCpuMatrixSummary(nullptr, 0, 0, &summary) &&
              summary.state == static_cast<std::uint32_t>(
                  knhv::CpuMatrixState::Empty) &&
              knhv::IsCpuMatrixSummaryValid(&summary));
}

void CheckSummaryGuards(TestState& state) {
    auto sample = MakeSample(0, knhv::kCpuMatrixFeatureVmx);
    knhv::CpuMatrixSummary summary = {};
    Check(state, "CPU matrix rejects a null sample array for nonzero count",
          !knhv::BuildCpuMatrixSummary(nullptr, 1, 1, &summary));
    Check(state, "CPU matrix rejects a sample count beyond the bound",
          !knhv::BuildCpuMatrixSummary(&sample,
                                       knhv::kCpuMatrixMaxProcessors + 1U, 1,
                                       &summary));
    Check(state, "CPU matrix rejects a tampered summary",
          knhv::BuildCpuMatrixSummary(&sample, 1, 1, &summary) &&
              (summary.feature_union |= 1ULL << 63, true) &&
              !knhv::IsCpuMatrixSummaryValid(&summary));
    Check(state, "CPU matrix rejects a tampered summary flag",
          knhv::BuildCpuMatrixSummary(&sample, 1, 1, &summary) &&
              (summary.flags &= ~knhv::kCpuMatrixSummaryAllVmx, true) &&
              !knhv::IsCpuMatrixSummaryValid(&summary));
}

std::vector<std::uint8_t> GroupRecord(
    std::initializer_list<PROCESSOR_GROUP_INFO> groups) {
    using knhv::preflight::kGroupInfoOffset;
    std::vector<std::uint8_t> bytes(
        kGroupInfoOffset + groups.size() * sizeof(PROCESSOR_GROUP_INFO));
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX header{};
    header.Relationship = RelationGroup;
    header.Size = static_cast<DWORD>(bytes.size());
    header.Group.MaximumGroupCount = static_cast<WORD>(groups.size());
    header.Group.ActiveGroupCount = header.Group.MaximumGroupCount;
    std::memcpy(bytes.data(), &header, kGroupInfoOffset);
    std::memcpy(bytes.data() + kGroupInfoOffset, groups.begin(),
                groups.size() * sizeof(PROCESSOR_GROUP_INFO));
    return bytes;
}

void CheckActiveProcessorTopology(TestState& state) {
    using knhv::preflight::DecodeActiveProcessorTopology;
    using knhv::preflight::LogicalProcessor;
    PROCESSOR_GROUP_INFO first{};
    first.MaximumProcessorCount = 64;
    first.ActiveProcessorCount = 2;
    first.ActiveProcessorMask = (1ULL << 63) | (1ULL << 1);
    PROCESSOR_GROUP_INFO second{};
    second.MaximumProcessorCount = 64;
    second.ActiveProcessorCount = 1;
    second.ActiveProcessorMask = 1ULL << 11;
    const auto record = GroupRecord({first, second});
    const std::vector<LogicalProcessor> expected = {{0, 1, 0}, {0, 63, 1}, {1, 11, 2}};
    std::vector<LogicalProcessor> processors;
    Check(state, "active topology decodes sparse multi-group masks including bit 63",
          DecodeActiveProcessorTopology(record.data(), record.size(), 2, processors) &&
              processors == expected);

    second.ActiveProcessorMask = 1ULL << 12;
    const auto changed = GroupRecord({first, second});
    std::vector<LogicalProcessor> confirmed;
    Check(state, "active masks distinguish a processor replacement at the same count",
          DecodeActiveProcessorTopology(changed.data(), changed.size(), 2, confirmed) &&
              confirmed.size() == processors.size() && confirmed != processors);

    auto missing_group = record;
    missing_group.resize(missing_group.size() - sizeof(PROCESSOR_GROUP_INFO));
    const auto returned_size = static_cast<DWORD>(missing_group.size());
    std::memcpy(missing_group.data() +
                    offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Size),
                &returned_size, sizeof(returned_size));
    Check(state, "active topology rejects a missing group even with matching record size",
          !DecodeActiveProcessorTopology(
              missing_group.data(), missing_group.size(), 2, processors) &&
              processors == expected);

    second.ActiveProcessorCount = 2;
    const auto bad_count = GroupRecord({first, second});
    Check(state, "active topology rejects a count that contradicts its mask",
          !DecodeActiveProcessorTopology(bad_count.data(), bad_count.size(), 2, processors) &&
              processors == expected);
    Check(state, "active topology rejects truncated headers, size and group mismatches",
          !DecodeActiveProcessorTopology(record.data(), 4, 2, processors) &&
              !DecodeActiveProcessorTopology(record.data(), record.size() - 1, 2, processors) &&
              !DecodeActiveProcessorTopology(record.data(), record.size(), 1, processors) &&
              processors == expected);
}

}  // namespace

void RunCpuMatrixModelContract(TestState& state) {
    CheckSampleValidation(state);
    CheckSummaryStates(state);
    CheckSummaryGuards(state);
    CheckActiveProcessorTopology(state);
}

}  // namespace knhv_tests
