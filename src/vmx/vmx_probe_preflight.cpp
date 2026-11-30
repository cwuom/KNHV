#include "knhv_vmx_probe_preflight.h"
#include "knhv_vmx_msrs.h"

#include <string.h>

namespace knhv {
namespace {

constexpr u64 kRequiredEptInvalidation =
    kVmxEptVpidCapInvept | kVmxEptVpidCapInveptSingleContext;
constexpr u32 kPinExternalInterruptExiting = 1U << 0;
constexpr u32 kPinNmiExiting = 1U << 3;
constexpr u32 kPrimaryHltExiting = 1U << 7;
constexpr u32 kPrimaryUnconditionalIoExiting = 1U << 24;
constexpr u32 kGuestIa32eControl = 1U << 9;
constexpr u32 kHostAddressSpaceSizeControl = 1U << 9;
constexpr u32 kEntryLoadGuestEfer = 1U << 15;
constexpr u32 kExitLoadHostEfer = 1U << 21;
constexpr u32 kDebugControls = 1U << 2;
constexpr u32 kCpuidNx = 1U << 20;
constexpr u32 kCpuidVmx = 1U << 5;
constexpr u32 kCpuidMsr = 1U << 5;
constexpr u32 kCpuidHypervisorPresent = 1U << 31;
constexpr u64 kVmxBasicPhysical32 = 1ULL << 48;
constexpr u32 kVmxBasicRegionSizeShift = 32U;
constexpr u64 kVmxBasicRegionSizeMask = 0x1FFFULL;
constexpr u32 kVmxBasicMemoryTypeShift = 50U;
constexpr u64 kVmxBasicMemoryTypeMask = 0xFULL;
constexpr u64 kVmxRegionWriteBack = 6U;
constexpr u64 kVmxRegionPageBytes = sizeof(VmxProbeVmcsPage);
constexpr u64 kVmcsRegionHeaderBytes = 2U * sizeof(u32);

constexpr VmxControlSet kProbeControls{
    sizeof(VmxControlSet), kVmxCapabilityContractVersion,
    kPinExternalInterruptExiting | kPinNmiExiting | kVmxPinActivatePreemptionTimer,
    kVmxPrimaryActivateSecondary | kPrimaryHltExiting | kPrimaryUnconditionalIoExiting,
    kVmxSecondaryEnableEpt, kHostAddressSpaceSizeControl | kExitLoadHostEfer | kDebugControls,
    kGuestIa32eControl | kEntryLoadGuestEfer | kDebugControls, 0};

// Intel SDM tables 27-5, 27-6, 27-14 and 27-17 identify the reserved default-one bits
// the active CR3 and debug controls are excluded from these masks
constexpr u32 kPinReservedDefaultOnes = 0x00000016U;
constexpr u32 kPrimaryReservedDefaultOnes = 0x04006172U;
constexpr u32 kExitReservedDefaultOnes = 0x00036DFBU;
constexpr u32 kEntryReservedDefaultOnes = 0x000011FBU;
constexpr u32 kControlPrerequisiteGaps = kVmxProbeGapFeatureControl | kVmxProbeGapEpt |
    kVmxProbeGapTimerControl | kVmxProbeGapGuestIa32e | kVmxProbeGapHostIa32e;

bool SupportsProbeRegionFormat(u64 basic) {
    // the isolated IA-32e profile uses one write-back page per VMX region
    const u64 bytes = (basic >> kVmxBasicRegionSizeShift) & kVmxBasicRegionSizeMask;
    const u64 memory_type = (basic >> kVmxBasicMemoryTypeShift) & kVmxBasicMemoryTypeMask;
    return bytes >= kVmcsRegionHeaderBytes && bytes <= kVmxRegionPageBytes &&
           memory_type == kVmxRegionWriteBack && (basic & kVmxBasicPhysical32) == 0;
}

bool IsProbeVmcsFrameInRange(u64 frame, u64 extent) {
    return frame != 0 && (frame & (kVmxRegionPageBytes - 1U)) == 0 &&
           frame <= extent - kVmxRegionPageBytes;
}

u32 ProbeVmcsRevision(const VmxProbeCapabilityObservation& observation,
                      const VmxProbePageInventory& inventory, u64 vmcs_frame) {
    const auto& sample = observation.sample;
    const auto& address = observation.address;
    const auto& identity = inventory.identity;
    if (!IsVmxCapabilitySampleUsable(&sample) || !SupportsProbeRegionFormat(sample.vmx_basic) ||
        sample.generation != address.generation || sample.generation != identity.generation ||
        sample.logical_index != address.logical_index || sample.logical_index != identity.logical_index ||
        identity.session.client_id == 0 || identity.session.generation == 0 ||
        identity.session.reserved != 0 || !IsVmxProbePhysicalWidthValid(address.physical_bits) ||
        inventory.count < kVmxProbeGuestPageCount + kVmxProbeEptTableCount ||
        inventory.count > kVmxProbePageLimit) return 0;

    const u64 extent = 1ULL << address.physical_bits;
    if (!IsProbeVmcsFrameInRange(vmcs_frame, extent)) return 0;
    for (u32 index = 0; index < inventory.count; ++index) {
        const u64 frame = inventory.pages[index].backing_physical;
        if (!IsProbeVmcsFrameInRange(frame, extent) || frame == vmcs_frame) return 0;
    }
    return static_cast<u32>(sample.vmx_basic & kVmxBasicRevisionMask);
}

VmxProbeAddressSample ReadProbeAddress(const VmxProbeCaptureSource& source,
                                       const VmxProbeCaptureCpu& cpu) {
    u32 registers[4]{};
    source.cpuid(source.context, kVmxProbeExtendedBaseLeaf, registers);
    const u32 maximum = registers[0];
    u32 feature_edx = 0;
    if (maximum >= kVmxProbeExtendedFeatureLeaf) {
        source.cpuid(source.context, kVmxProbeExtendedFeatureLeaf, registers);
        feature_edx = registers[3];
    }
    u32 size_eax = 0;
    if (maximum >= kVmxProbeAddressSizeLeaf) {
        source.cpuid(source.context, kVmxProbeAddressSizeLeaf, registers);
        size_eax = registers[0];
    }
    return DecodeVmxProbeAddressSample(maximum, feature_edx, size_eax,
                                       cpu.generation, cpu.logical_index);
}

VmxControlCapability MakeControlCapability(VmxControlEncoding encoding, u64 mandatory,
                                           u64 allowed) {
    return {sizeof(VmxControlCapability), kVmxCapabilityContractVersion,
            static_cast<u32>(encoding), 0, mandatory, allowed};
}

bool ReadPairCapability(const VmxProbeCaptureSource& source, u32 msr,
                         VmxControlCapability& control) {
    u64 raw = 0;
    if (!source.read_msr(source.context, msr, raw)) return false;
    control = MakeControlCapability(VmxControlEncoding::Pair32, raw & 0xFFFFFFFFULL, raw >> 32);
    return true;
}

bool ReadProbeControls(const VmxProbeCaptureSource& source, VmxCapabilitySample& sample) {
    const bool use_true = (sample.vmx_basic & kVmxBasicTrueControls) != 0;
    const u32 pin = use_true ? MSR_IA32_VMX_TRUE_PINBASED_CTLS : MSR_IA32_VMX_PINBASED_CTLS;
    const u32 primary = use_true ? MSR_IA32_VMX_TRUE_PROCBASED_CTLS : MSR_IA32_VMX_PROCBASED_CTLS;
    const u32 exit = use_true ? MSR_IA32_VMX_TRUE_EXIT_CTLS : MSR_IA32_VMX_EXIT_CTLS;
    const u32 entry = use_true ? MSR_IA32_VMX_TRUE_ENTRY_CTLS : MSR_IA32_VMX_ENTRY_CTLS;
    if (!ReadPairCapability(source, pin, sample.pin_controls) ||
        !ReadPairCapability(source, primary, sample.primary_controls) ||
        !ReadPairCapability(source, exit, sample.exit_controls) ||
        !ReadPairCapability(source, entry, sample.entry_controls)) return false;

    // optional capability MSRs may be absent until the parent control is advertised
    sample.secondary_controls = MakeControlCapability(VmxControlEncoding::Pair32, 0, 0);
    if ((sample.primary_controls.allowed_one & kVmxPrimaryActivateSecondary) != 0 &&
        !ReadPairCapability(source, MSR_IA32_VMX_PROCBASED_CTLS2,
                            sample.secondary_controls)) return false;
    constexpr u64 ept_or_vpid = kVmxSecondaryEnableEpt | kVmxSecondaryEnableVpid;
    if ((sample.secondary_controls.allowed_one & ept_or_vpid) != 0 &&
        !source.read_msr(source.context, MSR_IA32_VMX_EPT_VPID_CAP,
                         sample.ept_vpid_cap)) return false;

    sample.tertiary_controls = MakeControlCapability(VmxControlEncoding::AllowedOne64, 0, 0);
    return (sample.primary_controls.allowed_one & kVmxPrimaryActivateTertiary) == 0 ||
           source.read_msr(source.context, MSR_IA32_VMX_PROCBASED_CTLS3,
                           sample.tertiary_controls.allowed_one);
}

bool ReadProbeSample(const VmxProbeCaptureSource& source, VmxCapabilitySample& sample) {
    return source.read_msr(source.context, MSR_IA32_VMX_BASIC, sample.vmx_basic) &&
           source.read_msr(source.context, MSR_IA32_FEATURE_CONTROL, sample.feature_control) &&
           source.read_msr(source.context, MSR_IA32_VMX_CR0_FIXED0, sample.cr0_fixed0) &&
           source.read_msr(source.context, MSR_IA32_VMX_CR0_FIXED1, sample.cr0_fixed1) &&
           source.read_msr(source.context, MSR_IA32_VMX_CR4_FIXED0, sample.cr4_fixed0) &&
           source.read_msr(source.context, MSR_IA32_VMX_CR4_FIXED1, sample.cr4_fixed1) &&
           ReadProbeControls(source, sample) && IsVmxCapabilitySampleValid(&sample);
}

u32 ProbeCpuidStatus(const VmxProbeCaptureSource& source) {
    u32 registers[4]{};
    source.cpuid(source.context, 0, registers);
    // CPUID reports GenuineIntel in EBX, EDX and ECX order
    const bool intel = registers[1] == 0x756E6547U && registers[3] == 0x49656E69U &&
                       registers[2] == 0x6C65746EU;
    if (registers[0] < 1) return kVmxCapabilitySampleVmxUnavailable;
    source.cpuid(source.context, 1, registers);
    if ((registers[2] & kCpuidHypervisorPresent) != 0) return kVmxCapabilitySampleOwnerConflict;
    return intel && (registers[2] & kCpuidVmx) != 0 && (registers[3] & kCpuidMsr) != 0
               ? kVmxCapabilitySampleCollected : kVmxCapabilitySampleVmxUnavailable;
}

}  // namespace

VmxProbeCapabilityObservation CollectVmxProbeCapabilityObservation(
    const VmxProbeCaptureSource& source, const VmxProbeCaptureCpu& cpu) {
    if (source.cpuid == nullptr || source.read_msr == nullptr || cpu.generation == 0 ||
        cpu.logical_index >= kVmxCapabilityMaxProcessors || cpu.processor_group > 0xFFFFU ||
        cpu.processor_number >= 64U) return {};

    VmxProbeCapabilityObservation observation{};
    auto& sample = observation.sample;
    sample.size = sizeof(sample);
    sample.version = kVmxCapabilityContractVersion;
    sample.logical_index = cpu.logical_index;
    sample.processor_group = cpu.processor_group;
    sample.processor_number = cpu.processor_number;
    observation.address = ReadProbeAddress(source, cpu);
    const u32 status = ProbeCpuidStatus(source);
    if (status != kVmxCapabilitySampleCollected) {
        sample.status = status;
        return observation;
    }

    auto candidate = sample;
    candidate.generation = cpu.generation;
    candidate.status = status;
    if (!ReadProbeSample(source, candidate)) {
        sample.status = kVmxCapabilitySampleMsrReadFailed;
        return observation;
    }
    sample = candidate;
    u64 misc = 0;
    if ((sample.pin_controls.allowed_one & kVmxPinActivatePreemptionTimer) != 0 &&
        (GetVmxCapabilityFeatureFlags(&sample) & kVmxFeatureControlReady) != 0 &&
        source.read_msr(source.context, MSR_IA32_VMX_MISC, misc)) {
        (void)DecodeVmxProbeTimerCapability(sample, misc, observation.timer);
    }
    return observation;
}

bool PrepareVmxProbeVmcsPage(const VmxProbeCapabilityObservation& observation,
                             const VmxProbePageInventory& inventory,
                             u64 vmcs_frame, VmxProbeVmcsPage& page) {
    const u32 revision = ProbeVmcsRevision(observation, inventory, vmcs_frame);
    if (revision == 0) return false;
    memset(&page, 0, sizeof(page));
    page.revision = revision;
    return true;
}

bool VerifyVmxProbeVmcsPage(const VmxProbeVmcsPage& page, u32 expected_revision) {
    if (expected_revision == 0 || expected_revision > kVmxBasicRevisionMask ||
        page.revision != expected_revision || page.abort_indicator != 0) return false;
    for (const u8 value : page.data) {
        if (value != 0) return false;
    }
    return true;
}

bool VerifyUnexposedVmxProbeVmcs(const VmxProbeVmcsBacking& vmcs,
                                const VmxProbePageInventory& inventory) {
    return VerifyVmxProbeVmcsPage(vmcs.page,
        ProbeVmcsRevision(vmcs.observation, inventory, vmcs.frame));
}

VmxProbeAddressSample DecodeVmxProbeAddressSample(u32 max_extended_leaf,
                                                  u32 extended_feature_edx,
                                                  u32 address_size_eax,
                                                  u64 generation, u32 logical_index) {
    if (generation == 0 || logical_index >= kVmxCapabilityMaxProcessors) return {};
    VmxProbeAddressSample result{generation, logical_index, 0, VmxProbeNxState::Unknown};
    if (max_extended_leaf >= kVmxProbeExtendedFeatureLeaf) {
        result.nx = (extended_feature_edx & kCpuidNx) != 0
                        ? VmxProbeNxState::Supported : VmxProbeNxState::Unsupported;
    }
    const u32 physical_bits = address_size_eax & 0xFFU;
    if (max_extended_leaf >= kVmxProbeAddressSizeLeaf &&
        IsVmxProbePhysicalWidthValid(physical_bits)) {
        result.physical_bits = physical_bits;
    }
    return result;
}

bool BuildVmxProbeControlPlan(const VmxCapabilitySample& sample, u64 generation,
                              u32 logical_index, VmxProbeControlPlan& plan) {
    plan = {};
    if (sample.generation != generation || sample.logical_index != logical_index) return false;

    VmxControlSet controls{};
    if (!NormalizeVmxControlSet(&sample, &kProbeControls, &controls) ||
        (controls.pin_controls & ~(kProbeControls.pin_controls | kPinReservedDefaultOnes)) != 0 ||
        (controls.primary_controls & ~(kProbeControls.primary_controls |
                                       kPrimaryReservedDefaultOnes)) != 0 ||
        controls.secondary_controls != kProbeControls.secondary_controls ||
        (controls.exit_controls & ~(kProbeControls.exit_controls | kExitReservedDefaultOnes)) != 0 ||
        (controls.entry_controls & ~(kProbeControls.entry_controls | kEntryReservedDefaultOnes)) != 0 ||
        controls.tertiary_controls != 0) {
        return false;
    }
    plan = {generation, logical_index, controls};
    return true;
}

u32 ClassifyVmxProbeCapabilityGaps(const VmxCapabilitySample& sample,
                                  const VmxProbeTimerCapability& timer,
                                  const VmxProbeAddressSample& address,
                                  u64 generation, u32 logical_index) {
    const u64 features = GetVmxCapabilityFeatureFlags(&sample);
    if ((features & kVmxFeatureVmx) == 0) return kVmxProbeGapSampleUnavailable;
    if (sample.generation != generation || sample.logical_index != logical_index) {
        return kVmxProbeGapSampleIdentity;
    }

    u32 gaps = 0;
    if (!SupportsProbeRegionFormat(sample.vmx_basic)) gaps |= kVmxProbeGapRegionFormat;
    if ((features & kVmxFeatureControlReady) == 0) gaps |= kVmxProbeGapFeatureControl;
    if ((features & kVmxFeatureEpt) == 0) gaps |= kVmxProbeGapEpt;
    if ((sample.ept_vpid_cap & kRequiredEptInvalidation) != kRequiredEptInvalidation) {
        gaps |= kVmxProbeGapSingleContextInvept;
    }
    if ((sample.pin_controls.allowed_one & kVmxPinActivatePreemptionTimer) == 0) {
        gaps |= kVmxProbeGapTimerControl;
    } else if (timer.generation != generation || timer.logical_index != logical_index ||
               timer.rate_shift > kVmxProbeTimerMaxRateShift) {
        gaps |= kVmxProbeGapTimerObservation;
    }
    if ((sample.entry_controls.allowed_one & kGuestIa32eControl) == 0) {
        gaps |= kVmxProbeGapGuestIa32e;
    }
    if ((sample.exit_controls.allowed_one & kHostAddressSpaceSizeControl) == 0) {
        gaps |= kVmxProbeGapHostIa32e;
    }
    VmxProbeControlPlan plan{};
    if ((gaps & kControlPrerequisiteGaps) == 0 &&
        !BuildVmxProbeControlPlan(sample, generation, logical_index, plan)) {
        gaps |= kVmxProbeGapControlProfile;
    }
    if (address.generation != generation || address.logical_index != logical_index) {
        return gaps | kVmxProbeGapAddressObservation;
    }
    if (!IsVmxProbePhysicalWidthValid(address.physical_bits)) gaps |= kVmxProbeGapPhysicalWidth;
    if (address.nx == VmxProbeNxState::Unsupported) {
        gaps |= kVmxProbeGapNxUnsupported;
    } else if (address.nx != VmxProbeNxState::Supported) {
        gaps |= kVmxProbeGapNxObservation;
    }
    return gaps;
}

}  // namespace knhv
