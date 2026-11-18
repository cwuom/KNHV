#include "vmm_internal.h"
#include "knhv_vmx_probe_preflight.h"

namespace {

constexpr u32 kNestedSampleFailureMask =
    knhv::kVmxCapabilitySampleMsrReadFailed |
    knhv::kVmxCapabilitySampleOwnerConflict |
    knhv::kVmxCapabilitySampleVmxUnavailable;

void InitializeSample(VcpuContext* vcpu) {
    if (vcpu == nullptr) return;
    auto& sample = vcpu->NestedCapabilitySample;
    RtlZeroMemory(&sample, sizeof(sample));
    sample.size = sizeof(sample);
    sample.version = knhv::kVmxCapabilityContractVersion;
    sample.logical_index = CurrentProcessorIndex();
    PROCESSOR_NUMBER processor = {};
    KeGetCurrentProcessorNumberEx(&processor);
    sample.processor_group = processor.Group;
    sample.processor_number = processor.Number;
    sample.generation = static_cast<u64>(InterlockedCompareExchange64(
        &g_NestedCapabilityGeneration, 0, 0));
}

void MarkFailure(knhv::VmxCapabilitySample* sample, u32 status) {
    if (sample == nullptr) return;
    const u32 logical_index = sample->logical_index;
    const u32 processor_group = sample->processor_group;
    const u32 processor_number = sample->processor_number;
    RtlZeroMemory(sample, sizeof(*sample));
    sample->size = sizeof(*sample);
    sample->version = knhv::kVmxCapabilityContractVersion;
    sample->logical_index = logical_index;
    sample->processor_group = processor_group;
    sample->processor_number = processor_number;
    sample->status = status & kNestedSampleFailureMask;
    if (sample->status == 0) {
        sample->status = knhv::kVmxCapabilitySampleMsrReadFailed;
    }
}

bool ReadPairCapability(u32 msr, knhv::VmxControlCapability* capability) {
    if (capability == nullptr) return false;
    u64 raw = 0;
    if (!ReadMsrSafe(msr, &raw)) return false;
    *capability = {};
    capability->size = sizeof(*capability);
    capability->version = knhv::kVmxCapabilityContractVersion;
    capability->encoding = static_cast<u32>(
        knhv::VmxControlEncoding::Pair32);
    capability->mandatory_one = raw & 0xFFFFFFFFULL;
    capability->allowed_one = (raw >> 32) & 0xFFFFFFFFULL;
    return true;
}

void InitializeTertiaryCapability(knhv::VmxControlCapability* capability) {
    *capability = {};
    capability->size = sizeof(*capability);
    capability->version = knhv::kVmxCapabilityContractVersion;
    capability->encoding = static_cast<u32>(
        knhv::VmxControlEncoding::AllowedOne64);
}

bool ReadTertiaryCapability(knhv::VmxControlCapability* capability) {
    if (capability == nullptr) return false;
    u64 raw = 0;
    if (!ReadMsrSafe(MSR_IA32_VMX_PROCBASED_CTLS3, &raw)) return false;
    InitializeTertiaryCapability(capability);
    capability->allowed_one = raw;
    return true;
}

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

void CaptureProbeTimerCapability(VcpuContext& vcpu) {
    const auto& sample = vcpu.NestedCapabilitySample;
    if ((sample.pin_controls.allowed_one & knhv::kVmxPinActivatePreemptionTimer) == 0) return;
    u64 vmx_misc = 0;
    if (ReadMsrSafe(MSR_IA32_VMX_MISC, &vmx_misc)) {
        (void)knhv::DecodeVmxProbeTimerCapability(
            sample, vmx_misc, vcpu.NestedProbeTimerCapability);
    }
}

}  // namespace

void BeginNestedCapabilityObservation() {
    ResetNestedCapabilityObservation();
    if (InterlockedIncrement64(&g_NestedCapabilityGeneration) <= 0) {
        InterlockedExchange64(&g_NestedCapabilityGeneration, 1);
    }
}

void ResetNestedCapabilityObservation() {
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
    vcpu->NestedProbeTimerCapability = {};
    vcpu->NestedProbeAddressSample = {};
    InitializeSample(vcpu);
    auto& sample = vcpu->NestedCapabilitySample;

    int registers[4] = {};
    __cpuidex(registers, 1, 0);
    const u32 feature_ecx = static_cast<u32>(registers[2]);
    if ((feature_ecx & (1U << 31)) != 0) {
        MarkFailure(&sample, knhv::kVmxCapabilitySampleOwnerConflict);
        return;
    }
    if ((feature_ecx & (1U << 5)) == 0) {
        MarkFailure(&sample, knhv::kVmxCapabilitySampleVmxUnavailable);
        return;
    }
    if (sample.generation == 0 ||
        sample.logical_index >= knhv::kVmxCapabilityMaxProcessors ||
        sample.processor_number >= 64U) {
        MarkFailure(&sample, knhv::kVmxCapabilitySampleMsrReadFailed);
        return;
    }

    if (!ReadMsrSafe(MSR_IA32_VMX_BASIC, &sample.vmx_basic) ||
        !ReadMsrSafe(MSR_IA32_FEATURE_CONTROL, &sample.feature_control) ||
        !ReadMsrSafe(MSR_IA32_VMX_EPT_VPID_CAP, &sample.ept_vpid_cap) ||
        !ReadMsrSafe(MSR_IA32_VMX_CR0_FIXED0, &sample.cr0_fixed0) ||
        !ReadMsrSafe(MSR_IA32_VMX_CR0_FIXED1, &sample.cr0_fixed1) ||
        !ReadMsrSafe(MSR_IA32_VMX_CR4_FIXED0, &sample.cr4_fixed0) ||
        !ReadMsrSafe(MSR_IA32_VMX_CR4_FIXED1, &sample.cr4_fixed1)) {
        MarkFailure(&sample, knhv::kVmxCapabilitySampleMsrReadFailed);
        return;
    }

    const bool true_controls =
        (sample.vmx_basic & knhv::kVmxBasicTrueControls) != 0;
    const u32 pin_msr = true_controls ? MSR_IA32_VMX_TRUE_PINBASED_CTLS
                                      : MSR_IA32_VMX_PINBASED_CTLS;
    const u32 primary_msr = true_controls
                                ? MSR_IA32_VMX_TRUE_PROCBASED_CTLS
                                : MSR_IA32_VMX_PROCBASED_CTLS;
    const u32 exit_msr = true_controls ? MSR_IA32_VMX_TRUE_EXIT_CTLS
                                       : MSR_IA32_VMX_EXIT_CTLS;
    const u32 entry_msr = true_controls ? MSR_IA32_VMX_TRUE_ENTRY_CTLS
                                        : MSR_IA32_VMX_ENTRY_CTLS;
    if (!ReadPairCapability(pin_msr, &sample.pin_controls) ||
        !ReadPairCapability(primary_msr, &sample.primary_controls) ||
        !ReadPairCapability(MSR_IA32_VMX_PROCBASED_CTLS2,
                            &sample.secondary_controls) ||
        !ReadPairCapability(exit_msr, &sample.exit_controls) ||
        !ReadPairCapability(entry_msr, &sample.entry_controls)) {
        MarkFailure(&sample, knhv::kVmxCapabilitySampleMsrReadFailed);
        return;
    }

    if ((sample.primary_controls.allowed_one &
         knhv::kVmxPrimaryActivateTertiary) != 0) {
        if (!ReadTertiaryCapability(&sample.tertiary_controls)) {
            MarkFailure(&sample, knhv::kVmxCapabilitySampleMsrReadFailed);
            return;
        }
    } else {
        InitializeTertiaryCapability(&sample.tertiary_controls);
    }

    sample.status = knhv::kVmxCapabilitySampleCollected;
    if (!knhv::IsVmxCapabilitySampleValid(&sample)) {
        MarkFailure(&sample, knhv::kVmxCapabilitySampleMsrReadFailed);
        return;
    }
    CaptureProbeTimerCapability(*vcpu);
    vcpu->NestedProbeAddressSample = knhv::CaptureVmxProbeAddressSample(sample.generation);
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
        if (timer.generation == 0 || timer.generation != sample.generation ||
            timer.logical_index != index) continue;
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
        InitializeBlockedProfile(knhv::NestedRuntimeReason::MatrixInvalid,
                                  expected);
        return false;
    }

    const bool profile_built = knhv::BuildNestedRuntimeProfile(
        &matrix, false, &g_NestedRuntimeProfile);
    g_NestedCapabilityMatrix = matrix;
    MemoryBarrier();
    if (!profile_built ||
        !knhv::IsNestedRuntimeProfileValid(&g_NestedRuntimeProfile)) {
        InitializeBlockedProfile(knhv::NestedRuntimeReason::MatrixInvalid,
                                  expected);
        return false;
    }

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
