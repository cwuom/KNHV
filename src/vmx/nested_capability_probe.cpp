#include "vmm_internal.h"
#include "knhv_vmx_probe_preflight.h"

namespace {

void InitializeBlockedProfile(knhv::NestedRuntimeReason reason,
                              u32 expected) {
    const u32 safe_expected =
        expected <= knhv::kVmxCapabilityMaxProcessors ? expected : 0U;
    RtlZeroMemory(&g_NestedRuntimeProfile,
                  sizeof(g_NestedRuntimeProfile));
    g_NestedRuntimeProfile.size = sizeof(g_NestedRuntimeProfile);
    g_NestedRuntimeProfile.version =
        knhv::kNestedRuntimeContractVersion;
    g_NestedRuntimeProfile.state = static_cast<u32>(
        knhv::NestedRuntimeState::Blocked);
    g_NestedRuntimeProfile.reason = static_cast<u32>(reason);
    g_NestedRuntimeProfile.expected_processors = safe_expected;
    g_NestedRuntimeProfile.required_features =
        knhv::kNestedRuntimeRequiredFeatures;
    g_NestedRuntimeProfile.required_ept_vpid_caps =
        knhv::kNestedRuntimeRequiredEptVpidCaps;
}
}  // namespace

void BeginNestedCapabilityObservation() {
    ResetNestedCapabilityObservation();
    if (InterlockedIncrement64(&g_NestedCapabilityGeneration) <= 0) {
        InterlockedExchange64(&g_NestedCapabilityGeneration, 1);
    }
}

void ResetNestedCapabilityObservation() {
    WithdrawNativeNestedHardwareRuntime();
    RtlZeroMemory(&g_NestedCapabilityMatrix,
                  sizeof(g_NestedCapabilityMatrix));
    RtlZeroMemory(&g_NestedRuntimeProfile,
                  sizeof(g_NestedRuntimeProfile));
    g_NestedRuntimeProfile.size = sizeof(g_NestedRuntimeProfile);
    g_NestedRuntimeProfile.version =
        knhv::kNestedRuntimeContractVersion;
    g_NestedRuntimeProfile.state = static_cast<u32>(
        knhv::NestedRuntimeState::NotCollected);
    g_NestedRuntimeProfile.reason = static_cast<u32>(
        knhv::NestedRuntimeReason::None);
    g_NestedRuntimeProfile.required_features =
        knhv::kNestedRuntimeRequiredFeatures;
    g_NestedRuntimeProfile.required_ept_vpid_caps =
        knhv::kNestedRuntimeRequiredEptVpidCaps;
}

void CaptureNestedCapabilitySample(VcpuContext* vcpu) {
    if (vcpu == nullptr) return;
    const auto generation = static_cast<u64>(InterlockedCompareExchange64(
        &g_NestedCapabilityGeneration, 0, 0));
    const auto observation = knhv::CaptureVmxProbeCapabilityObservation(generation);
    vcpu->NestedCapabilitySample = observation.sample;
    vcpu->NestedProbeTimerCapability = observation.timer;
    vcpu->NestedProbeAddressSample = observation.address;
    CaptureNativeNestedHostCapabilities(*vcpu, generation);
}

bool PublishNestedCapabilityObservation() {
    const u32 expected = ExpectedLaunchProcessorCount();
    ResetNestedCapabilityObservation();
    if (g_VcpuData == nullptr || expected == 0 ||
        expected > knhv::kVmxCapabilityMaxProcessors) {
        InitializeBlockedProfile(knhv::NestedRuntimeReason::MatrixIncomplete,
                                  expected);
        return false;
    }

    const SIZE_T bytes = sizeof(knhv::VmxCapabilitySample) * expected;
    auto* samples = static_cast<knhv::VmxCapabilitySample*>(ExAllocatePool2(
        POOL_FLAG_NON_PAGED, bytes, TAG_HV00));
    if (samples == nullptr) {
        InitializeBlockedProfile(knhv::NestedRuntimeReason::MatrixIncomplete,
                                  expected);
        return false;
    }
    RtlZeroMemory(samples, bytes);

    u32 sample_count = 0;
    u32 timer_sample_count = 0;
    u32 timer_min_shift = knhv::kVmxProbeTimerMaxRateShift;
    u32 timer_max_shift = 0;
    const auto generation = static_cast<u64>(InterlockedCompareExchange64(
        &g_NestedCapabilityGeneration, 0, 0));
    u32 eligible_count = 0;
    int first_eligible_cpu = -1;
    u32 capability_gaps = 0;
    for (u32 index = 0; index < g_ProcessorCount; ++index) {
        if (!ShouldLaunchOnThisProcessor(index)) continue;
        if (sample_count >= expected) {
            ExFreePoolWithTag(samples, TAG_HV00);
            InitializeBlockedProfile(
                knhv::NestedRuntimeReason::MatrixIncomplete, expected);
            return false;
        }
        const auto& vcpu = g_VcpuData[index];
        const auto& sample = vcpu.NestedCapabilitySample;
        samples[sample_count++] = sample;
        const auto& timer = vcpu.NestedProbeTimerCapability;
        const u32 gaps = knhv::ClassifyVmxProbeCapabilityGaps(
            sample, timer, vcpu.NestedProbeAddressSample, generation, index);
        capability_gaps |= gaps;
        if (gaps == 0) {
            if (first_eligible_cpu < 0) first_eligible_cpu = static_cast<int>(index);
            ++eligible_count;
        }
        if (timer.generation == 0 || timer.generation != generation ||
            timer.generation != sample.generation || timer.logical_index != index ||
            timer.rate_shift > knhv::kVmxProbeTimerMaxRateShift) continue;
        ++timer_sample_count;
        if (timer.rate_shift < timer_min_shift) timer_min_shift = timer.rate_shift;
        if (timer.rate_shift > timer_max_shift) timer_max_shift = timer.rate_shift;
    }

    KNHV_PASSIVE_PRINT(
        "[KNHV] nested probe prerequisites: eligible=%u/%u first_cpu=%d gaps=0x%04X generation=%llu\n",
        eligible_count, expected, first_eligible_cpu, capability_gaps, generation);
    knhv::VmxCapabilityMatrix matrix = {};
    const bool matrix_built = knhv::BuildVmxCapabilityMatrix(
        samples, sample_count, expected, &matrix);
    ExFreePoolWithTag(samples, TAG_HV00);
    if (!matrix_built) {
        InitializeBlockedProfile(knhv::NestedRuntimeReason::MatrixInvalid, 0);
        return false;
    }
    if (matrix.valid_count != 0 && matrix.generation != generation) {
        InitializeBlockedProfile(knhv::NestedRuntimeReason::GenerationInvalid, expected);
        KNHV_PASSIVE_PRINT(
            "[KNHV] nested capability generation mismatch: observed=%llu current=%llu\n",
            matrix.generation, generation);
        return false;
    }

    const bool profile_built = knhv::BuildNestedRuntimeProfile(
        &matrix, false, &g_NestedRuntimeProfile);
    if (!profile_built ||
        !knhv::IsNestedRuntimeProfileValid(&g_NestedRuntimeProfile)) {
        InitializeBlockedProfile(knhv::NestedRuntimeReason::MatrixInvalid, 0);
        return false;
    }
    g_NestedCapabilityMatrix = matrix;
    MemoryBarrier();

    KNHV_PASSIVE_PRINT(
        "[KNHV] nested capability observation: state=%lu reason=%lu "
        "generation=%llu processors=%lu/%lu features=0x%llX "
        "ept_vpid=0x%llX\n",
        g_NestedRuntimeProfile.state, g_NestedRuntimeProfile.reason,
        g_NestedRuntimeProfile.generation,
        g_NestedRuntimeProfile.valid_processors,
        g_NestedRuntimeProfile.expected_processors,
        g_NestedRuntimeProfile.observed_features,
        g_NestedRuntimeProfile.observed_ept_vpid_caps);
    KNHV_PASSIVE_PRINT(
        "[KNHV] nested probe timer: sampled=%u/%u min_shift=%u max_shift=%u\n",
        timer_sample_count, sample_count,
        timer_sample_count == 0 ? 0U : timer_min_shift, timer_max_shift);
    return true;
}
