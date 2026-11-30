#include "test_support.h"

#include "knhv_nested_admission.h"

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
    sample.processor_number = index;
    sample.status = knhv::kVmxCapabilitySampleCollected;
    sample.generation = 11;
    sample.vmx_basic = 1 | knhv::kVmxBasicTrueControls;
    sample.feature_control = knhv::kVmxFeatureControlLock |
                             knhv::kVmxFeatureControlVmxonOutsideSmx;
    sample.ept_vpid_cap = knhv::kVmxEptVpidCapBasicEpt |
                          knhv::kVmxEptVpidCapFullInvept |
                          knhv::kVmxEptVpidCapFullInvvpid;
    sample.pin_controls = PairCapability(0, 0xFFFFFFFFU);
    sample.primary_controls = PairCapability(0, 0xFFFFFFFFU);
    sample.secondary_controls = PairCapability(0, 0xFFFFFFFFU);
    sample.tertiary_controls = TertiaryCapability(~0ULL);
    sample.exit_controls = PairCapability(0, 0xFFFFFFFFU);
    sample.entry_controls = PairCapability(0, 0xFFFFFFFFU);
    sample.cr0_fixed1 = ~0ULL;
    sample.cr4_fixed1 = ~0ULL;
    return sample;
}

knhv::NestedRuntimeProfile MakeProfile(bool engine_integrated) {
    knhv::VmxCapabilitySample samples[2] = {MakeSample(0), MakeSample(1)};
    knhv::VmxCapabilityMatrix matrix = {};
    knhv::NestedRuntimeProfile profile = {};
    if (!knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) ||
        !knhv::BuildNestedRuntimeProfile(&matrix, engine_integrated,
                                         &profile)) {
        return {};
    }
    return profile;
}

knhv::NestedAdmissionRequest MakeRequest(std::uint32_t child_layer,
                                         std::uint64_t generation) {
    knhv::NestedAdmissionRequest request = {};
    request.size = sizeof(request);
    request.version = knhv::kNestedLayerContractVersion;
    request.child_layer = child_layer;
    request.expected_generation = generation;
    request.required_features = knhv::kNestedRuntimeRequiredFeatures;
    request.required_ept_vpid_caps = knhv::kNestedRuntimeRequiredEptVpidCaps;
    return request;
}

void CheckOfferConstruction(TestState& state) {
    const knhv::NestedRuntimeProfile candidate = MakeProfile(true);
    knhv::NestedLayerOffer offer = {};
    Check(state, "nested offer derives an executable profile",
          knhv::BuildNestedLayerOfferFromProfile(&candidate, 0, true, false,
                                                 &offer) &&
              knhv::IsNestedLayerOfferValid(&offer) &&
              (offer.flags & knhv::kNestedLayerEngineReady) != 0 &&
              (offer.flags & knhv::kNestedLayerForwardsNested) != 0);

    const knhv::NestedRuntimeProfile observed = MakeProfile(false);
    knhv::NestedLayerOffer blocked = {};
    Check(state, "observed-only profile does not advertise an engine",
          knhv::BuildNestedLayerOfferFromProfile(&observed, 0, true, false,
                                                 &blocked) &&
              knhv::IsNestedLayerOfferValid(&blocked) &&
              (blocked.flags & knhv::kNestedLayerEngineReady) == 0 &&
              blocked.exposed_features == 0 &&
              blocked.forwarded_features == 0);
}

void CheckAdmissionChain(TestState& state) {
    const knhv::NestedRuntimeProfile candidate = MakeProfile(true);
    knhv::NestedLayerOffer l0 = {};
    Check(state, "candidate profile can construct the L0 offer",
          knhv::BuildNestedLayerOfferFromProfile(&candidate, 0, true, false,
                                                 &l0));
    knhv::NestedAdmissionRequest l1_request =
        MakeRequest(1, candidate.generation);
    knhv::NestedAdmissionDecision decision = {};
    Check(state, "L0 admits a directly hosted nested L1",
          knhv::EvaluateNestedAdmission(&l0, &l1_request, &decision) ==
              knhv::NestedAdmissionState::Admitted &&
              knhv::IsNestedAdmissionDecisionValid(&decision) &&
              decision.effective_features == l0.exposed_features);

    knhv::NestedLayerOffer l1 = {};
    Check(state, "an L1 offer can be built without forwarding",
          knhv::BuildNestedLayerOfferFromProfile(&candidate, 1, false, false,
                                                 &l1));
    const knhv::NestedAdmissionRequest l2_request =
        MakeRequest(2, candidate.generation);
    Check(state, "a non-forwarding L1 blocks a third-level hypervisor",
          knhv::EvaluateNestedAdmission(&l1, &l2_request, &decision) ==
              knhv::NestedAdmissionState::Blocked &&
              decision.reason == static_cast<std::uint32_t>(
                                     knhv::NestedAdmissionReason::
                                         ParentNotForwarding) &&
              knhv::IsNestedAdmissionDecisionValid(&decision));

    Check(state, "a forwarding L1 admits the next level",
          knhv::BuildNestedLayerOfferFromProfile(&candidate, 1, true, false,
                                                 &l1) &&
              knhv::EvaluateNestedAdmission(&l1, &l2_request, &decision) ==
                  knhv::NestedAdmissionState::Admitted);
}

void CheckAdmissionFailures(TestState& state) {
    const knhv::NestedRuntimeProfile candidate = MakeProfile(true);
    knhv::NestedLayerOffer offer = {};
    knhv::BuildNestedLayerOfferFromProfile(&candidate, 0, true, false,
                                           &offer);
    knhv::NestedAdmissionDecision decision = {};
    auto request = MakeRequest(1, candidate.generation + 1);
    Check(state, "nested admission rejects a stale generation",
          knhv::EvaluateNestedAdmission(&offer, &request, &decision) ==
              knhv::NestedAdmissionState::Blocked &&
              decision.reason == static_cast<std::uint32_t>(
                                     knhv::NestedAdmissionReason::
                                         GenerationMismatch));

    request = MakeRequest(1, candidate.generation);
    offer.exposed_features &= ~knhv::kVmxFeatureTscScaling;
    offer.forwarded_features &= ~knhv::kVmxFeatureTscScaling;
    request.required_features |= knhv::kVmxFeatureTscScaling;
    Check(state, "nested admission reports a missing forwarded feature",
          knhv::EvaluateNestedAdmission(&offer, &request, &decision) ==
              knhv::NestedAdmissionState::Blocked &&
              decision.reason == static_cast<std::uint32_t>(
                                     knhv::NestedAdmissionReason::FeatureMissing));

    knhv::BuildNestedLayerOfferFromProfile(&candidate, 0, true, true, &offer);
    request = MakeRequest(1, candidate.generation);
    Check(state, "synthetic offers cannot grant hardware nested admission",
          knhv::EvaluateNestedAdmission(&offer, &request, &decision) ==
              knhv::NestedAdmissionState::Blocked &&
              decision.reason == static_cast<std::uint32_t>(
                                     knhv::NestedAdmissionReason::
                                         SyntheticNotAllowed));
    request.flags = knhv::kNestedAdmissionAllowSynthetic;
    Check(state, "the retired lab opt-in cannot enable a software nested engine",
          knhv::EvaluateNestedAdmission(&offer, &request, &decision) ==
              knhv::NestedAdmissionState::Blocked &&
              decision.reason == static_cast<std::uint32_t>(
                  knhv::NestedAdmissionReason::SyntheticNotAllowed) &&
              decision.effective_features == 0);

    Check(state, "synthetic admission builder preserves the laboratory flag",
          knhv::BuildSyntheticNestedAdmission(candidate.generation, &decision) &&
              knhv::IsNestedAdmissionDecisionValid(&decision) &&
              (decision.flags & knhv::kNestedAdmissionDecisionSynthetic) != 0);

    knhv::NestedAdmissionDecision limited = {};
    limited.size = sizeof(limited);
    limited.version = knhv::kNestedLayerContractVersion;
    limited.state = static_cast<std::uint32_t>(
        knhv::NestedAdmissionState::Admitted);
    limited.reason = static_cast<std::uint32_t>(
        knhv::NestedAdmissionReason::None);
    limited.child_layer = 1;
    limited.generation = candidate.generation;
    limited.effective_features = knhv::kVmxFeatureVmx;
    Check(state, "admission feature queries enforce the granted intersection",
          knhv::IsNestedAdmissionFeatureGranted(
              &limited, knhv::kVmxFeatureVmx, 0) &&
              !knhv::IsNestedAdmissionFeatureGranted(
                  &limited, knhv::kVmxFeatureEpt,
                  knhv::kVmxEptVpidCapBasicEpt));

    auto malformed = offer;
    malformed.flags &= ~knhv::kNestedLayerForwardsNested;
    Check(state, "offer validation rejects hidden forwarded capabilities",
          !knhv::IsNestedLayerOfferValid(&malformed));
    request.required_features = 0;
    Check(state, "request validation requires a VMX capability",
          !knhv::IsNestedAdmissionRequestValid(&request));
    Check(state, "depth mismatch is a blocked admission",
          (request = MakeRequest(2, candidate.generation),
           knhv::EvaluateNestedAdmission(&offer, &request, &decision) ==
               knhv::NestedAdmissionState::Blocked) &&
              decision.reason == static_cast<std::uint32_t>(
                                     knhv::NestedAdmissionReason::DepthInvalid));

    const std::uint64_t management_features =
        knhv::kNestedRuntimeRequiredFeatures;
    const std::uint64_t management_caps =
        knhv::kNestedRuntimeRequiredEptVpidCaps;
    Check(state, "management admission exposes the observed VMX contract",
          knhv::BuildManagementNestedAdmission(
              candidate.generation, management_features, management_caps,
              &decision) &&
              knhv::IsNestedAdmissionDecisionValid(&decision) &&
              (decision.flags &
               knhv::kNestedAdmissionDecisionManagementOnly) != 0 &&
              decision.effective_features == management_features &&
              decision.effective_ept_vpid_caps == management_caps);

    Check(state, "management admission rejects a missing VMX feature",
          !knhv::BuildManagementNestedAdmission(
              candidate.generation,
              management_features & ~knhv::kVmxFeatureVmx, management_caps,
              &decision));
}

}  // namespace

void RunNestedAdmissionContract(TestState& state) {
    CheckOfferConstruction(state);
    CheckAdmissionChain(state);
    CheckAdmissionFailures(state);
}

}  // namespace knhv_tests
