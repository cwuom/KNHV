#include "test_support.h"

#include "knhv_vmx_capability.h"
#include "knhv_nested_runtime.h"

namespace knhv_tests {
namespace {

knhv::VmxControlCapability PairCapability(std::uint32_t mandatory,
                                           std::uint32_t allowed) {
    knhv::VmxControlCapability capability = {};
    capability.size = sizeof(capability);
    capability.version = knhv::kVmxCapabilityContractVersion;
    capability.encoding = static_cast<std::uint32_t>(
        knhv::VmxControlEncoding::Pair32);
    capability.mandatory_one = mandatory;
    capability.allowed_one = allowed;
    return capability;
}

knhv::VmxControlCapability TertiaryCapability(std::uint64_t allowed) {
    knhv::VmxControlCapability capability = {};
    capability.size = sizeof(capability);
    capability.version = knhv::kVmxCapabilityContractVersion;
    capability.encoding = static_cast<std::uint32_t>(
        knhv::VmxControlEncoding::AllowedOne64);
    capability.allowed_one = allowed;
    return capability;
}

knhv::VmxCapabilitySample MakeSample(std::uint32_t index) {
    knhv::VmxCapabilitySample sample = {};
    sample.size = sizeof(sample);
    sample.version = knhv::kVmxCapabilityContractVersion;
    sample.logical_index = index;
    sample.processor_group = 0;
    sample.processor_number = index;
    sample.status = knhv::kVmxCapabilitySampleCollected;
    sample.generation = 9;
    sample.vmx_basic = 1 | knhv::kVmxBasicTrueControls;
    sample.feature_control = knhv::kVmxFeatureControlLock |
                             knhv::kVmxFeatureControlVmxonOutsideSmx;
    sample.ept_vpid_cap = knhv::kVmxEptVpidCapBasicEpt |
                          knhv::kVmxEptVpidCapFullInvept |
                          knhv::kVmxEptVpidCapFullInvvpid;
    sample.pin_controls = PairCapability(0, 0xFFFFFFFFU);
    sample.primary_controls = PairCapability(
        0, 0xFFFFFFFFU);
    sample.secondary_controls = PairCapability(
        0, 0xFFFFFFFFU);
    sample.tertiary_controls = TertiaryCapability(~0ULL);
    sample.exit_controls = PairCapability(0, 0xFFFFFFFFU);
    sample.entry_controls = PairCapability(0, 0xFFFFFFFFU);
    sample.cr0_fixed0 = 0;
    sample.cr0_fixed1 = ~0ULL;
    sample.cr4_fixed0 = 0;
    sample.cr4_fixed1 = ~0ULL;
    return sample;
}

knhv::VmxControlSet MakeRequest() {
    knhv::VmxControlSet request = {};
    request.size = sizeof(request);
    request.version = knhv::kVmxCapabilityContractVersion;
    request.primary_controls = knhv::kVmxPrimaryActivateSecondary |
                               knhv::kVmxPrimaryActivateTertiary;
    request.secondary_controls = knhv::kVmxSecondaryEnableEpt |
                                 knhv::kVmxSecondaryEnableVpid |
                                 knhv::kVmxSecondaryEnableTscScaling;
    request.tertiary_controls = 1ULL;
    return request;
}

void CheckControlEncoding(TestState& state) {
    auto capability = PairCapability(0x2U, 0x7U);
    Check(state, "VMX pair capability accepts mandatory-one bits",
          knhv::IsVmxControlCapabilityValid(&capability));
    std::uint64_t normalized = 0;
    Check(state, "VMX control normalization adds mandatory bits",
          knhv::NormalizeVmxControlValue(&capability, 0x4, &normalized) &&
              normalized == 0x6 &&
              knhv::IsVmxControlValueAllowed(&capability, normalized));
    Check(state, "VMX pair capability rejects high requested bits",
          !knhv::NormalizeVmxControlValue(&capability, 1ULL << 32,
                                          &normalized));
    auto impossible = PairCapability(0x8U, 0x7U);
    Check(state, "VMX capability rejects mandatory bits outside allowed mask",
          !knhv::IsVmxControlCapabilityValid(&impossible));
    auto tertiary = TertiaryCapability(1ULL << 42);
    Check(state, "VMX tertiary capability uses the 64-bit allowed mask",
          knhv::NormalizeVmxControlValue(&tertiary, 1ULL << 42,
                                         &normalized) &&
              normalized == (1ULL << 42));
    tertiary.mandatory_one = 1;
    Check(state, "VMX tertiary capability rejects mandatory bits",
          !knhv::IsVmxControlCapabilityValid(&tertiary));
}

void CheckSampleContract(TestState& state) {
    auto sample = MakeSample(0);
    Check(state, "VMX capability sample validates with all controls",
          knhv::IsVmxCapabilitySampleValid(&sample) &&
              knhv::IsVmxCapabilitySampleUsable(&sample));
    const std::uint64_t features = knhv::GetVmxCapabilityFeatureFlags(&sample);
    Check(state, "VMX feature derivation includes EPT, VPID, and TSC scaling",
          (features & (knhv::kVmxFeatureEpt | knhv::kVmxFeatureVpid |
                       knhv::kVmxFeatureTscScaling)) ==
              (knhv::kVmxFeatureEpt | knhv::kVmxFeatureVpid |
               knhv::kVmxFeatureTscScaling));

    auto failed = knhv::VmxCapabilitySample{};
    failed.size = sizeof(failed);
    failed.version = knhv::kVmxCapabilityContractVersion;
    failed.logical_index = 1;
    failed.processor_number = 1;
    failed.status = knhv::kVmxCapabilitySampleMsrReadFailed |
                    knhv::kVmxCapabilitySampleOwnerConflict;
    Check(state, "VMX failed sample is valid but unusable",
          knhv::IsVmxCapabilitySampleValid(&failed) &&
              !knhv::IsVmxCapabilitySampleUsable(&failed));

    auto contradictory = sample;
    contradictory.status |= knhv::kVmxCapabilitySampleMsrReadFailed;
    Check(state, "VMX sample rejects collected and failure together",
          !knhv::IsVmxCapabilitySampleValid(&contradictory));
    auto bad_fixed = sample;
    bad_fixed.cr0_fixed0 = 1;
    bad_fixed.cr0_fixed1 = 0;
    Check(state, "VMX sample rejects contradictory fixed CR masks",
          !knhv::IsVmxCapabilitySampleValid(&bad_fixed));
    auto bad_encoding = sample;
    bad_encoding.tertiary_controls.encoding = static_cast<std::uint32_t>(
        knhv::VmxControlEncoding::Pair32);
    Check(state, "VMX sample rejects a tertiary pair encoding",
          !knhv::IsVmxCapabilitySampleValid(&bad_encoding));
    auto unknown_ept_bit = sample;
    unknown_ept_bit.ept_vpid_cap |= 1ULL << 2;
    Check(state, "VMX sample rejects reserved EPT capability bits",
          !knhv::IsVmxCapabilitySampleValid(&unknown_ept_bit));
}

void CheckControlDependencies(TestState& state) {
    const auto sample = MakeSample(0);
    const auto request = MakeRequest();
    knhv::VmxControlSet normalized = {};
    Check(state, "VMX control set normalizes with explicit dependencies",
          knhv::NormalizeVmxControlSet(&sample, &request, &normalized) &&
              (normalized.primary_controls &
               knhv::kVmxPrimaryActivateSecondary) != 0 &&
              (normalized.secondary_controls & knhv::kVmxSecondaryEnableEpt) !=
                  0);

    auto missing_primary = request;
    missing_primary.primary_controls = knhv::kVmxPrimaryActivateTertiary;
    Check(state, "VMX control set rejects secondary controls without activation",
          !knhv::NormalizeVmxControlSet(&sample, &missing_primary,
                                        &normalized));
    auto missing_ept = sample;
    missing_ept.ept_vpid_cap &= ~knhv::kVmxEptVpidCapBasicEpt;
    Check(state, "VMX control set rejects EPT without basic EPT capability",
          !knhv::NormalizeVmxControlSet(&missing_ept, &request, &normalized));
    auto missing_vpid = sample;
    missing_vpid.ept_vpid_cap &= ~knhv::kVmxEptVpidCapInvvpid;
    Check(state, "VMX control set rejects VPID without INVVPID",
          !knhv::NormalizeVmxControlSet(&missing_vpid, &request,
                                        &normalized));
    auto unlocked = sample;
    unlocked.feature_control &= ~knhv::kVmxFeatureControlLock;
    Check(state, "VMX control set rejects an unlocked feature-control MSR",
          !knhv::NormalizeVmxControlSet(&unlocked, &request, &normalized));
}

void CheckMatrixContract(TestState& state) {
    knhv::VmxCapabilitySample samples[2] = {MakeSample(0), MakeSample(1)};
    knhv::VmxCapabilityMatrix matrix = {};
    Check(state, "VMX capability matrix builds a uniform result",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              matrix.state == static_cast<std::uint32_t>(
                  knhv::VmxCapabilityMatrixState::CompleteUniform) &&
              knhv::IsVmxCapabilityMatrixUniform(
                  &matrix, knhv::kVmxFeatureEpt | knhv::kVmxFeatureVpid,
                  knhv::kVmxEptVpidCapBasicEpt));
    samples[1].ept_vpid_cap &= ~knhv::kVmxEptVpidCapInvvpidRetainGlobals;
    Check(state, "VMX capability matrix reports mixed EPT capabilities",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              matrix.state == static_cast<std::uint32_t>(
                  knhv::VmxCapabilityMatrixState::CompleteMixed) &&
              !knhv::IsVmxCapabilityMatrixUniform(&matrix, 0, 0));

    auto failed = knhv::VmxCapabilitySample{};
    failed.size = sizeof(failed);
    failed.version = knhv::kVmxCapabilityContractVersion;
    failed.logical_index = 1;
    failed.processor_number = 1;
    failed.status = knhv::kVmxCapabilitySampleOwnerConflict;
    samples[1] = failed;
    Check(state, "VMX capability matrix keeps owner failures incomplete",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              matrix.state == static_cast<std::uint32_t>(
                  knhv::VmxCapabilityMatrixState::Incomplete) &&
              matrix.invalid_count == 1);

    samples[1] = samples[0];
    Check(state, "VMX capability matrix rejects duplicate processor identity",
          !knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix));
    Check(state, "VMX capability matrix rejects an oversized expectation",
          !knhv::BuildVmxCapabilityMatrix(samples, 0,
                                          knhv::kVmxCapabilityMaxProcessors + 1,
                                          &matrix));

    samples[1] = MakeSample(1);
    Check(state, "VMX capability matrix summary validates its flags",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              knhv::IsVmxCapabilityMatrixValid(&matrix));
    matrix.flags ^= knhv::kVmxMatrixAllVmx;
    Check(state, "VMX capability matrix rejects forged summary flags",
          !knhv::IsVmxCapabilityMatrixValid(&matrix));
}

void CheckNestedRuntimeProfile(TestState& state) {
    knhv::VmxCapabilitySample samples[2] = {MakeSample(0), MakeSample(1)};
    knhv::VmxCapabilityMatrix matrix = {};
    knhv::NestedRuntimeProfile profile = {};
    knhv::InitializeNestedRuntimeProfile(&profile);
    Check(state, "nested runtime query starts as unavailable",
          knhv::IsNestedRuntimeProfileValid(&profile) &&
              knhv::ClassifyNestedRuntimeProfile(&profile) ==
                  knhv::HvStatus::NestedUnavailable);
    Check(state, "nested runtime profile observes a complete physical contract",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              knhv::BuildNestedRuntimeProfile(&matrix, false, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::Observed) &&
              profile.reason == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeReason::EngineNotIntegrated) &&
              knhv::IsNestedRuntimeProfileValid(&profile));
    Check(state, "nested runtime candidate requires an integrated engine",
          knhv::BuildNestedRuntimeProfile(&matrix, true, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::ExecutableCandidate) &&
              knhv::ClassifyNestedRuntimeProfile(&profile) ==
                  knhv::HvStatus::Success &&
              knhv::IsNestedRuntimeProfileValid(&profile));

    samples[0].secondary_controls.allowed_one &=
        ~static_cast<std::uint64_t>(knhv::kVmxSecondaryEnableEpt);
    samples[1].secondary_controls.allowed_one &=
        ~static_cast<std::uint64_t>(knhv::kVmxSecondaryEnableEpt);
    Check(state, "nested runtime blocks a missing required feature",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              knhv::BuildNestedRuntimeProfile(&matrix, false, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::Blocked) &&
              profile.reason == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeReason::RequiredFeatureMissing) &&
              knhv::IsNestedRuntimeProfileValid(&profile));

    samples[0] = MakeSample(0);
    samples[1] = MakeSample(1);
    samples[1].ept_vpid_cap &= ~knhv::kVmxEptVpidCapInvvpidRetainGlobals;
    Check(state, "nested runtime blocks mixed physical capabilities",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              knhv::BuildNestedRuntimeProfile(&matrix, false, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::Blocked) &&
              profile.reason == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeReason::MatrixMixed) &&
              knhv::IsNestedRuntimeProfileValid(&profile));

    matrix.flags ^= knhv::kVmxMatrixAllVmx;
    Check(state, "nested runtime rejects a forged capability matrix",
          !knhv::BuildNestedRuntimeProfile(&matrix, false, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::Blocked) &&
              profile.reason == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeReason::MatrixInvalid) &&
              knhv::IsNestedRuntimeProfileValid(&profile));

    Check(state, "nested runtime blocks an absent capability matrix",
          !knhv::BuildNestedRuntimeProfile(nullptr, false, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::Blocked) &&
              profile.reason == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeReason::InvalidParameter) &&
              knhv::IsNestedRuntimeProfileValid(&profile));

    profile.reserved[0] = 1U;
    Check(state, "nested runtime query rejects a corrupted profile",
          knhv::ClassifyNestedRuntimeProfile(&profile) ==
              knhv::HvStatus::RecoveryRequired);
    Check(state, "nested runtime query rejects a null profile",
          knhv::ClassifyNestedRuntimeProfile(nullptr) ==
              knhv::HvStatus::InvalidParameter);
}

}  // namespace

void RunVmxCapabilityModelContract(TestState& state) {
    CheckControlEncoding(state);
    CheckSampleContract(state);
    CheckControlDependencies(state);
    CheckMatrixContract(state);
    CheckNestedRuntimeProfile(state);
}

}  // namespace knhv_tests
