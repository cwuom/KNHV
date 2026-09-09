#include "knhv_nested_admission.h"

namespace knhv {
namespace {

bool IsVersionedSizeValid(u32 version, u32 size, u32 required) {
    return version == kNestedLayerContractVersion && size >= required &&
           size <= kNestedLayerMaxStructSize;
}

bool IsStateValid(u32 state) {
    return state <= static_cast<u32>(NestedAdmissionState::Blocked);
}

bool IsReasonValid(u32 reason) {
    return reason <=
           static_cast<u32>(NestedAdmissionReason::SyntheticNotAllowed);
}

bool IsKnownFeatures(u64 features) {
    return (features & ~kVmxCapabilityKnownFeatureMask) == 0;
}

bool IsKnownEptVpidCaps(u64 capabilities) {
    return (capabilities & ~kVmxEptVpidCapKnownMask) == 0;
}

void InitializeOffer(NestedLayerOffer* offer) {
    *offer = {};
    offer->size = sizeof(*offer);
    offer->version = kNestedLayerContractVersion;
}

void InitializeDecision(NestedAdmissionDecision* decision) {
    *decision = {};
    decision->size = sizeof(*decision);
    decision->version = kNestedLayerContractVersion;
    decision->state = static_cast<u32>(NestedAdmissionState::Invalid);
    decision->reason =
        static_cast<u32>(NestedAdmissionReason::InvalidParameter);
}

NestedAdmissionState Block(NestedAdmissionDecision* decision,
                           NestedAdmissionReason reason, u32 child_layer,
                           u64 generation) {
    decision->state = static_cast<u32>(NestedAdmissionState::Blocked);
    decision->reason = static_cast<u32>(reason);
    decision->child_layer = child_layer;
    decision->generation = generation;
    decision->effective_features = 0;
    decision->effective_ept_vpid_caps = 0;
    return NestedAdmissionState::Blocked;
}

}  // namespace

bool IsNestedLayerOfferValid(const NestedLayerOffer* offer) {
    if (offer == nullptr ||
        !IsVersionedSizeValid(offer->version, offer->size,
                              sizeof(NestedLayerOffer)) ||
        offer->layer > kNestedLayerMaxDepth ||
        (offer->flags & ~kNestedLayerKnownFlagMask) != 0 ||
        offer->generation == 0 || !IsKnownFeatures(offer->exposed_features) ||
        !IsKnownFeatures(offer->forwarded_features) ||
        !IsKnownEptVpidCaps(offer->exposed_ept_vpid_caps) ||
        !IsKnownEptVpidCaps(offer->forwarded_ept_vpid_caps) ||
        (offer->forwarded_features & ~offer->exposed_features) != 0 ||
        (offer->forwarded_ept_vpid_caps &
         ~offer->exposed_ept_vpid_caps) != 0) {
        return false;
    }
    for (const u32 value : offer->reserved) {
        if (value != 0) return false;
    }
    if ((offer->flags & kNestedLayerEngineReady) == 0 &&
        (offer->exposed_features != 0 ||
         offer->exposed_ept_vpid_caps != 0)) {
        return false;
    }
    if ((offer->flags & kNestedLayerForwardsNested) == 0 &&
        (offer->forwarded_features != 0 ||
         offer->forwarded_ept_vpid_caps != 0)) {
        return false;
    }
    if ((offer->flags & kNestedLayerForwardsNested) != 0 &&
        (offer->flags & kNestedLayerEngineReady) == 0) {
        return false;
    }
    if ((offer->flags & kNestedLayerEngineReady) != 0 &&
        (offer->exposed_features & kVmxFeatureVmx) == 0) {
        return false;
    }
    return true;
}

bool IsNestedAdmissionRequestValid(const NestedAdmissionRequest* request) {
    if (request == nullptr ||
        !IsVersionedSizeValid(request->version, request->size,
                              sizeof(NestedAdmissionRequest)) ||
        request->child_layer == 0 ||
        request->child_layer > kNestedLayerMaxDepth ||
        (request->flags & ~kNestedAdmissionKnownFlagMask) != 0 ||
        request->expected_generation == 0 ||
        !IsKnownFeatures(request->required_features) ||
        !IsKnownEptVpidCaps(request->required_ept_vpid_caps) ||
        (request->required_features & kVmxFeatureVmx) == 0) {
        return false;
    }
    for (const u64 value : request->reserved) {
        if (value != 0) return false;
    }
    return true;
}

bool IsNestedAdmissionDecisionValid(const NestedAdmissionDecision* decision) {
    if (decision == nullptr ||
        !IsVersionedSizeValid(decision->version, decision->size,
                              sizeof(NestedAdmissionDecision)) ||
        !IsStateValid(decision->state) || !IsReasonValid(decision->reason) ||
        (decision->flags & ~kNestedAdmissionDecisionKnownFlagMask) != 0 ||
        !IsKnownFeatures(decision->effective_features) ||
        !IsKnownEptVpidCaps(decision->effective_ept_vpid_caps)) {
        return false;
    }
    for (const u64 value : decision->reserved) {
        if (value != 0) return false;
    }

    const auto state = static_cast<NestedAdmissionState>(decision->state);
    const auto reason = static_cast<NestedAdmissionReason>(decision->reason);
    if (state == NestedAdmissionState::Invalid) {
        return reason == NestedAdmissionReason::InvalidParameter &&
               decision->child_layer == 0 && decision->flags == 0 &&
               decision->generation == 0 &&
               decision->effective_features == 0 &&
               decision->effective_ept_vpid_caps == 0;
    }
    if (decision->child_layer == 0 ||
        decision->child_layer > kNestedLayerMaxDepth ||
        decision->generation == 0) {
        return false;
    }
    if (state == NestedAdmissionState::Admitted) {
        return reason == NestedAdmissionReason::None &&
               (decision->effective_features & kVmxFeatureVmx) != 0;
    }
    return reason != NestedAdmissionReason::None &&
           decision->flags == 0 &&
           decision->effective_features == 0 &&
           decision->effective_ept_vpid_caps == 0;
}

bool BuildManagementNestedAdmission(
    u64 generation, u64 effective_features,
    u64 effective_ept_vpid_caps, NestedAdmissionDecision* decision) {
    if (decision == nullptr) return false;
    InitializeDecision(decision);
    if (generation == 0 ||
        !IsKnownFeatures(effective_features) ||
        !IsKnownEptVpidCaps(effective_ept_vpid_caps) ||
        (effective_features & kVmxFeatureVmx) == 0) {
        return false;
    }

    decision->state = static_cast<u32>(NestedAdmissionState::Admitted);
    decision->reason = static_cast<u32>(NestedAdmissionReason::None);
    decision->child_layer = 1;
    decision->flags = kNestedAdmissionDecisionManagementOnly;
    decision->generation = generation;
    decision->effective_features = effective_features;
    decision->effective_ept_vpid_caps = effective_ept_vpid_caps;
    return IsNestedAdmissionDecisionValid(decision);
}

bool IsNestedAdmissionFeatureGranted(
    const NestedAdmissionDecision* decision, u64 required_features,
    u64 required_ept_vpid_caps) {
    return IsNestedAdmissionDecisionValid(decision) &&
           decision->state ==
               static_cast<u32>(NestedAdmissionState::Admitted) &&
           IsKnownFeatures(required_features) &&
           IsKnownEptVpidCaps(required_ept_vpid_caps) &&
           (required_features & ~decision->effective_features) == 0 &&
           (required_ept_vpid_caps &
            ~decision->effective_ept_vpid_caps) == 0;
}

bool BuildNestedLayerOfferFromProfile(const NestedRuntimeProfile* profile,
                                      u32 layer, bool forwards_nested,
                                      bool synthetic,
                                      NestedLayerOffer* offer) {
    if (offer == nullptr) return false;
    InitializeOffer(offer);
    if (profile == nullptr || !IsNestedRuntimeProfileValid(profile) ||
        layer > kNestedLayerMaxDepth || profile->generation == 0) {
        return false;
    }

    offer->layer = layer;
    offer->generation = profile->generation;
    if (synthetic) offer->flags |= kNestedLayerSynthetic;

    if (profile->state !=
        static_cast<u32>(NestedRuntimeState::ExecutableCandidate)) {
        return true;
    }

    offer->flags |= kNestedLayerEngineReady;
    offer->exposed_features = profile->observed_features;
    offer->exposed_ept_vpid_caps = profile->observed_ept_vpid_caps;
    if (forwards_nested) {
        offer->flags |= kNestedLayerForwardsNested;
        offer->forwarded_features = offer->exposed_features;
        offer->forwarded_ept_vpid_caps = offer->exposed_ept_vpid_caps;
    }
    return IsNestedLayerOfferValid(offer);
}

bool BuildSyntheticNestedAdmission(u64 generation,
                                   NestedAdmissionDecision* decision) {
    if (decision == nullptr) return false;
    InitializeDecision(decision);
    if (generation == 0) return false;

    NestedLayerOffer offer = {};
    offer.size = sizeof(offer);
    offer.version = kNestedLayerContractVersion;
    offer.layer = 0;
    offer.flags = kNestedLayerEngineReady | kNestedLayerSynthetic;
    offer.generation = generation;
    offer.exposed_features = kNestedRuntimeRequiredFeatures;
    offer.exposed_ept_vpid_caps = kNestedRuntimeRequiredEptVpidCaps;
    if (!IsNestedLayerOfferValid(&offer)) return false;

    NestedAdmissionRequest request = {};
    request.size = sizeof(request);
    request.version = kNestedLayerContractVersion;
    request.child_layer = 1;
    request.flags = kNestedAdmissionAllowSynthetic;
    request.expected_generation = generation;
    request.required_features = kNestedRuntimeRequiredFeatures;
    request.required_ept_vpid_caps = kNestedRuntimeRequiredEptVpidCaps;
    if (EvaluateNestedAdmission(&offer, &request, decision) !=
            NestedAdmissionState::Admitted ||
        !IsNestedAdmissionDecisionValid(decision) ||
        (decision->flags & kNestedAdmissionDecisionSynthetic) == 0) {
        InitializeDecision(decision);
        return false;
    }
    return true;
}

NestedAdmissionState EvaluateNestedAdmission(
    const NestedLayerOffer* offer, const NestedAdmissionRequest* request,
    NestedAdmissionDecision* decision) {
    if (decision == nullptr) return NestedAdmissionState::Invalid;
    InitializeDecision(decision);
    if (!IsNestedLayerOfferValid(offer) ||
        !IsNestedAdmissionRequestValid(request)) {
        return NestedAdmissionState::Invalid;
    }

    decision->child_layer = request->child_layer;
    decision->generation = offer->generation;
    if (request->expected_generation != offer->generation) {
        return Block(decision, NestedAdmissionReason::GenerationMismatch,
                     request->child_layer, offer->generation);
    }
    if (request->child_layer != offer->layer + 1U) {
        return Block(decision, NestedAdmissionReason::DepthInvalid,
                     request->child_layer, offer->generation);
    }
    if ((offer->flags & kNestedLayerSynthetic) != 0 &&
        (request->flags & kNestedAdmissionAllowSynthetic) == 0) {
        return Block(decision, NestedAdmissionReason::SyntheticNotAllowed,
                     request->child_layer, offer->generation);
    }
    if ((offer->flags & kNestedLayerEngineReady) == 0) {
        return Block(decision, NestedAdmissionReason::EngineNotIntegrated,
                     request->child_layer, offer->generation);
    }
    if (offer->layer != 0 &&
        (offer->flags & kNestedLayerForwardsNested) == 0) {
        return Block(decision, NestedAdmissionReason::ParentNotForwarding,
                     request->child_layer, offer->generation);
    }

    const bool direct_child = offer->layer == 0;
    const u64 available_features =
        direct_child ? offer->exposed_features : offer->forwarded_features;
    const u64 available_ept_vpid_caps = direct_child
                                            ? offer->exposed_ept_vpid_caps
                                            : offer->forwarded_ept_vpid_caps;
    if ((request->required_features & ~available_features) != 0) {
        return Block(decision, NestedAdmissionReason::FeatureMissing,
                     request->child_layer, offer->generation);
    }
    if ((request->required_ept_vpid_caps & ~available_ept_vpid_caps) != 0) {
        return Block(decision,
                     NestedAdmissionReason::EptVpidCapabilityMissing,
                     request->child_layer, offer->generation);
    }

    decision->state = static_cast<u32>(NestedAdmissionState::Admitted);
    decision->reason = static_cast<u32>(NestedAdmissionReason::None);
    decision->flags = (offer->flags & kNestedLayerSynthetic) != 0
                          ? kNestedAdmissionDecisionSynthetic
                          : 0U;
    decision->effective_features = available_features;
    decision->effective_ept_vpid_caps = available_ept_vpid_caps;
    return NestedAdmissionState::Admitted;
}

}  // namespace knhv
