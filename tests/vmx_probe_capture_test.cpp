#include "test_support.h"

#include "knhv_vmx_msrs.h"
#include "knhv_vmx_probe_preflight.h"

#include <cstring>
#include <vector>

namespace knhv_tests {
namespace {

using namespace knhv;

constexpr VmxProbeCaptureCpu kCpu{9, 3, 2, 1};
constexpr u32 kVmxFeatureBit = 1U << 5;
constexpr u32 kMsrFeatureBit = 1U << 5;
constexpr u32 kOuterHypervisorBit = 1U << 31;
constexpr u64 kSinglePageVmxRegion = 4096ULL << 32;
constexpr u64 kWriteBackVmxRegion = 6ULL << 50;
constexpr u64 kValidVmxBasic = 1 | kVmxBasicTrueControls |
                              kSinglePageVmxRegion | kWriteBackVmxRegion;

struct CaptureFixture {
    u32 maximum_basic_leaf = 1;
    u32 maximum_extended_leaf = kVmxProbeAddressSizeLeaf;
    u32 feature_ecx = kVmxFeatureBit;
    u32 feature_edx = kMsrFeatureBit;
    bool intel = true;
    u64 basic = kValidVmxBasic;
    u64 feature_control = kVmxFeatureControlLock | kVmxFeatureControlVmxonOutsideSmx;
    u64 primary = 0xFFFFFFFFU;
    u64 secondary = kVmxSecondaryEnableEpt | kVmxSecondaryEnableVpid;
    u32 failing_msr = 0;
    std::vector<u32> cpuid_reads;
    std::vector<u32> msr_reads;

    bool ReadMsr(u32 msr, u64& value) {
        msr_reads.push_back(msr);
        if (msr == failing_msr) return false;
        switch (msr) {
            case MSR_IA32_VMX_BASIC: value = basic; return true;
            case MSR_IA32_FEATURE_CONTROL: value = feature_control; return true;
            case MSR_IA32_VMX_CR0_FIXED0:
            case MSR_IA32_VMX_CR4_FIXED0: value = 0; return true;
            case MSR_IA32_VMX_CR0_FIXED1:
            case MSR_IA32_VMX_CR4_FIXED1: value = ~0ULL; return true;
            case MSR_IA32_VMX_PROCBASED_CTLS:
            case MSR_IA32_VMX_TRUE_PROCBASED_CTLS: value = primary << 32; return true;
            case MSR_IA32_VMX_PINBASED_CTLS:
            case MSR_IA32_VMX_TRUE_PINBASED_CTLS:
            case MSR_IA32_VMX_ENTRY_CTLS:
            case MSR_IA32_VMX_TRUE_ENTRY_CTLS:
            case MSR_IA32_VMX_EXIT_CTLS:
            case MSR_IA32_VMX_TRUE_EXIT_CTLS: value = 0xFFFFFFFF00000000ULL; return true;
            case MSR_IA32_VMX_PROCBASED_CTLS2: value = secondary << 32; return true;
            case MSR_IA32_VMX_EPT_VPID_CAP:
                value = kVmxEptVpidCapBasicEpt | kVmxEptVpidCapFullInvept;
                return true;
            case MSR_IA32_VMX_PROCBASED_CTLS3: value = 1; return true;
            case MSR_IA32_VMX_MISC: value = 5; return true;
            default: return false;
        }
    }

    void ReadCpuid(u32 leaf, u32 (&registers)[4]) {
        cpuid_reads.push_back(leaf);
        for (auto& value : registers) value = 0;
        switch (leaf) {
            case 0:
                registers[0] = maximum_basic_leaf;
                if (intel) {
                    registers[1] = 0x756E6547U;
                    registers[2] = 0x6C65746EU;
                    registers[3] = 0x49656E69U;
                }
                break;
            case 1: registers[2] = feature_ecx; registers[3] = feature_edx; break;
            case kVmxProbeExtendedBaseLeaf: registers[0] = maximum_extended_leaf; break;
            case kVmxProbeExtendedFeatureLeaf: registers[3] = 1U << 20; break;
            case kVmxProbeAddressSizeLeaf: registers[0] = 46; break;
        }
    }

    VmxProbeCapabilityObservation Collect(const VmxProbeCaptureCpu& cpu = kCpu) {
        cpuid_reads.clear();
        msr_reads.clear();
        return CollectVmxProbeCapabilityObservation({
            this,
            [](void* context, u32 leaf, u32 (&registers)[4]) {
                static_cast<CaptureFixture*>(context)->ReadCpuid(leaf, registers);
            },
            [](void* context, u32 msr, u64& value) {
                return static_cast<CaptureFixture*>(context)->ReadMsr(msr, value);
            }}, cpu);
    }

    bool SawMsr(u32 msr) const {
        for (const auto read : msr_reads) {
            if (read == msr) return true;
        }
        return false;
    }
};

u32 Gaps(const VmxProbeCapabilityObservation& observation) {
    return ClassifyVmxProbeCapabilityGaps(observation.sample, observation.timer,
        observation.address, kCpu.generation, kCpu.logical_index);
}

void CheckRegionFormat(TestState& state) {
    CaptureFixture fixture;
    // this bit is also part of the WinDbg capture format
    constexpr u32 region_gap = 0x4000U;
    const auto refuses_region = [&](u64 basic) {
        fixture.basic = basic;
        const auto observation = fixture.Collect();
        return observation.sample.status == kVmxCapabilitySampleCollected &&
               Gaps(observation) == region_gap;
    };
    const u64 no_size = kValidVmxBasic & ~kSinglePageVmxRegion;
    Check(state, "isolated preflight rejects a VMX region smaller than its header",
          refuses_region(no_size) && refuses_region(no_size | (7ULL << 32)));
    Check(state, "isolated preflight rejects a VMX region larger than its page",
          refuses_region(kValidVmxBasic | (1ULL << 32)));
    Check(state, "isolated preflight rejects VMX regions requiring non-write-back memory",
          refuses_region(kValidVmxBasic & ~kWriteBackVmxRegion));
    Check(state, "isolated IA-32e preflight rejects the legacy 32-bit VMX pointer format",
          refuses_region(kValidVmxBasic | (1ULL << 48)));
}

void CheckPreparedVmcsPage(TestState& state) {
    CaptureFixture fixture;
    auto observation = fixture.Collect();
    VmxProbePageInventory inventory{};
    inventory.identity = {{17, 4, 0}, kCpu.generation, kCpu.logical_index};
    inventory.count = kVmxProbeGuestPageCount + kVmxProbeEptTableCount;
    for (u32 index = 0; index < inventory.count; ++index) {
        inventory.pages[index].backing_physical = (index + 1U) * kEptPageSize;
    }
    const u64 extent = 1ULL << observation.address.physical_bits;
    VmxProbeVmcsPage page{};
    std::memset(&page, 0xA5, sizeof(page));
    const auto before = page;
    const auto rejects = [&](u64 frame) {
        return !PrepareVmxProbeVmcsPage(observation, inventory, frame, page) &&
               std::memcmp(&page, &before, sizeof(page)) == 0;
    };
    Check(state, "VMCS preparation rejects zero, unaligned and out-of-width frames",
          rejects(0) && rejects(extent - kEptPageSize + 1U) && rejects(extent));
    bool rejects_all_aliases = true;
    for (u32 index = 0; index < inventory.count; ++index) {
        rejects_all_aliases = rejects(inventory.pages[index].backing_physical) &&
                              rejects_all_aliases;
    }
    Check(state, "VMCS preparation refuses to overwrite any guest or EPT frame",
          rejects_all_aliases);
    ++observation.sample.logical_index;
    const bool foreign_cpu = rejects(extent - kEptPageSize);
    --observation.sample.logical_index;
    ++observation.address.generation;
    const bool stale_capture = rejects(extent - kEptPageSize);
    --observation.address.generation;
    Check(state, "VMCS preparation requires the same captured CPU and generation",
          foreign_cpu && stale_capture);
    fixture.basic &= ~kWriteBackVmxRegion;
    observation = fixture.Collect();
    Check(state, "VMCS preparation leaves the buffer untouched for unsupported region memory",
          rejects(extent - kEptPageSize));
    fixture.basic = kValidVmxBasic;
    observation = fixture.Collect();
    Check(state, "a private page at the end of the observed width gets a regular VMCS header",
          PrepareVmxProbeVmcsPage(observation, inventory, extent - kEptPageSize, page) &&
              VerifyVmxProbeVmcsPage(page, 1));
    page.revision |= 1U << 31;
    const bool shadow_rejected = !VerifyVmxProbeVmcsPage(page, 1);
    page.revision = 1;
    ++page.abort_indicator;
    const bool aborted_rejected = !VerifyVmxProbeVmcsPage(page, 1);
    page.abort_indicator = 0;
    page.data[sizeof(page.data) - 1U] = 1;
    Check(state, "VMCS readback catches shadow, abort and dirty tail data",
          shadow_rejected && aborted_rejected && !VerifyVmxProbeVmcsPage(page, 1));
}

void CheckPositiveSamples(TestState& state) {
    CaptureFixture fixture;
    const auto native = fixture.Collect();
    VmxProbeControlPlan hardware_controls{};
    Check(state, "physical probe entry isolates guest debug state and saves it on exit",
          BuildVmxProbeControlPlan(native.sample, kCpu.generation, kCpu.logical_index, hardware_controls) &&
              (hardware_controls.controls.entry_controls & (1U << 2)) != 0 &&
              (hardware_controls.controls.exit_controls & (1U << 2)) != 0);
    Check(state, "capability capture ties control, address and timer observations to one CPU",
          Gaps(native) == 0 && native.sample.processor_group == kCpu.processor_group &&
          native.sample.processor_number == kCpu.processor_number &&
          native.address.physical_bits == 46 && native.address.nx == VmxProbeNxState::Supported &&
          native.timer.rate_shift == 5 && fixture.SawMsr(MSR_IA32_VMX_TRUE_PINBASED_CTLS) &&
          !fixture.SawMsr(MSR_IA32_VMX_PINBASED_CTLS));

    fixture.basic &= ~kVmxBasicTrueControls;
    const auto legacy = fixture.Collect();
    Check(state, "legacy capability capture selects the legacy control MSRs",
          Gaps(legacy) == 0 && fixture.SawMsr(MSR_IA32_VMX_PINBASED_CTLS) &&
          !fixture.SawMsr(MSR_IA32_VMX_TRUE_PINBASED_CTLS));

    fixture.primary &= ~(kVmxPrimaryActivateSecondary | kVmxPrimaryActivateTertiary);
    const auto primary_only = fixture.Collect();
    Check(state, "capability capture skips absent secondary, tertiary and EPT/VPID MSRs",
          primary_only.sample.status == kVmxCapabilitySampleCollected &&
          (Gaps(primary_only) & kVmxProbeGapEpt) != 0 &&
          !fixture.SawMsr(MSR_IA32_VMX_PROCBASED_CTLS2) &&
          !fixture.SawMsr(MSR_IA32_VMX_PROCBASED_CTLS3) &&
          !fixture.SawMsr(MSR_IA32_VMX_EPT_VPID_CAP));

    fixture.primary |= kVmxPrimaryActivateSecondary;
    fixture.secondary = 0;
    const auto no_ept_vpid = fixture.Collect();
    Check(state, "secondary controls without EPT or VPID skip the EPT/VPID capability MSR",
          no_ept_vpid.sample.status == kVmxCapabilitySampleCollected &&
          fixture.SawMsr(MSR_IA32_VMX_PROCBASED_CTLS2) &&
          !fixture.SawMsr(MSR_IA32_VMX_EPT_VPID_CAP));
    fixture.secondary = kVmxSecondaryEnableVpid;
    const auto vpid_only = fixture.Collect();
    Check(state, "VPID alone enumerates the shared EPT/VPID capability MSR",
          vpid_only.sample.status == kVmxCapabilitySampleCollected &&
          fixture.SawMsr(MSR_IA32_VMX_EPT_VPID_CAP));
}

void CheckCpuidLimits(TestState& state) {
    CaptureFixture fixture;
    fixture.feature_ecx |= kOuterHypervisorBit;
    const auto owned = fixture.Collect();
    Check(state, "an advertised outer hypervisor is reported without reading VMX MSRs",
          owned.sample.status == kVmxCapabilitySampleOwnerConflict &&
          owned.address.physical_bits == 46 && fixture.msr_reads.empty());

    fixture.feature_ecx = kVmxFeatureBit;
    fixture.maximum_basic_leaf = 0;
    fixture.maximum_extended_leaf = kVmxProbeExtendedBaseLeaf;
    const auto limited = fixture.Collect();
    Check(state, "capability capture reads only enumerated CPUID leaves",
          limited.sample.status == kVmxCapabilitySampleVmxUnavailable &&
          limited.address.physical_bits == 0 && limited.address.nx == VmxProbeNxState::Unknown &&
          fixture.msr_reads.empty() &&
          fixture.cpuid_reads == std::vector<u32>{kVmxProbeExtendedBaseLeaf, 0});

    fixture.maximum_basic_leaf = 1;
    fixture.feature_edx = 0;
    const auto no_rdmsr = fixture.Collect();
    const bool skipped_unavailable_msr = fixture.msr_reads.empty();
    fixture.feature_edx = kMsrFeatureBit;
    fixture.feature_ecx = 0;
    const auto no_vmx = fixture.Collect();
    const bool skipped_unavailable_vmx = fixture.msr_reads.empty();
    fixture.feature_ecx = kVmxFeatureBit;
    fixture.intel = false;
    const auto other_vendor = fixture.Collect();
    Check(state, "unavailable Intel MSR access is reported before any MSR read",
          no_rdmsr.sample.status == kVmxCapabilitySampleVmxUnavailable && skipped_unavailable_msr &&
          no_vmx.sample.status == kVmxCapabilitySampleVmxUnavailable && skipped_unavailable_vmx &&
          other_vendor.sample.status == kVmxCapabilitySampleVmxUnavailable &&
          fixture.msr_reads.empty());

    auto invalid_cpu = kCpu;
    invalid_cpu.processor_number = 64;
    const auto invalid = fixture.Collect(invalid_cpu);
    Check(state, "invalid CPU identity suppresses all capability reads",
          invalid.address.generation == 0 && fixture.cpuid_reads.empty() &&
          fixture.msr_reads.empty());
}

void CheckReadFailures(TestState& state) {
    CaptureFixture fixture;
    fixture.failing_msr = MSR_IA32_VMX_PROCBASED_CTLS2;
    const auto failed = fixture.Collect();
    Check(state, "failed advertised VMX capability read publishes a zero-payload failure",
          failed.sample.status == kVmxCapabilitySampleMsrReadFailed &&
          IsVmxCapabilitySampleValid(&failed.sample) && failed.sample.generation == 0 &&
          failed.address.generation == kCpu.generation && failed.timer.generation == 0);

    fixture.failing_msr = MSR_IA32_VMX_MISC;
    const auto no_timer = fixture.Collect();
    Check(state, "timer MSR failure preserves the core VMX sample and reports its timer gap",
          no_timer.sample.status == kVmxCapabilitySampleCollected &&
          no_timer.timer.generation == 0 && Gaps(no_timer) == kVmxProbeGapTimerObservation);

    fixture.feature_control = kVmxFeatureControlLock;
    const auto locked = fixture.Collect();
    Check(state, "VMX-disabled feature control preserves diagnostics and skips timer sampling",
          locked.sample.status == kVmxCapabilitySampleCollected &&
          (Gaps(locked) & kVmxProbeGapFeatureControl) != 0 &&
          !fixture.SawMsr(MSR_IA32_VMX_MISC));
}

}  // namespace

void RunVmxProbeCaptureContract(TestState& state) {
    CheckPositiveSamples(state);
    CheckRegionFormat(state);
    CheckPreparedVmcsPage(state);
    CheckCpuidLimits(state);
    CheckReadFailures(state);
}

}  // namespace knhv_tests
