#include "knhv_nested_runtime.h"

namespace knhv {
namespace {

bool IsVersionedSizeValid(u32 version, u32 size, u32 required) {
    return version == kNestedRuntimeContractVersion && size >= required &&
           size <= kNestedRuntimeMaxStructSize;
}

bool IsStateValid(u32 state) {
    return state <= static_cast<u32>(NestedRuntimeState::Blocked);
}

bool IsReasonValid(u32 reason) {
    return reason <=
           static_cast<u32>(NestedRuntimeReason::EngineNotIntegrated);
}

void InitializeProfile(NestedRuntimeProfile* profile) {
    *profile = {};
    profile->size = sizeof(*profile);
    profile->version = kNestedRuntimeContractVersion;
    profile->state = static_cast<u32>(NestedRuntimeState::NotCollected);
    profile->reason = static_cast<u32>(NestedRuntimeReason::None);
    profile->required_features = kNestedRuntimeRequiredFeatures;
    profile->required_ept_vpid_caps = kNestedRuntimeRequiredEptVpidCaps;
}

void BlockProfile(NestedRuntimeProfile* profile, NestedRuntimeReason reason) {
    profile->state = static_cast<u32>(NestedRuntimeState::Blocked);
    profile->reason = static_cast<u32>(reason);
}

bool IsCompleteUniform(const NestedRuntimeProfile& profile) {
    return profile.expected_processors != 0 &&
           profile.expected_processors == profile.sampled_processors &&
           profile.sampled_processors == profile.valid_processors &&
           profile.generation != 0 && profile.inconsistent_features == 0 &&
           profile.inconsistent_ept_vpid_caps == 0;
}

}  // namespace

bool IsNestedRuntimeProfileValid(const NestedRuntimeProfile* profile) {
    if (profile == nullptr ||
        !IsVersionedSizeValid(profile->version, profile->size,
                              sizeof(NestedRuntimeProfile)) ||
        !IsStateValid(profile->state) || !IsReasonValid(profile->reason) ||
        profile->reserved0 != 0 ||
        profile->required_features != kNestedRuntimeRequiredFeatures ||
        profile->required_ept_vpid_caps != kNestedRuntimeRequiredEptVpidCaps ||
        (profile->observed_features & ~kVmxCapabilityKnownFeatureMask) != 0 ||
        (profile->optional_features & ~kNestedRuntimeOptionalFeatures) != 0 ||
        profile->optional_features !=
            (profile->observed_features & kNestedRuntimeOptionalFeatures) ||
        (profile->observed_ept_vpid_caps &
         ~kVmxEptVpidCapKnownMask) != 0 ||
        (profile->inconsistent_features &
         ~kVmxCapabilityKnownFeatureMask) != 0 ||
        (profile->inconsistent_ept_vpid_caps &
         ~kVmxEptVpidCapKnownMask) != 0 ||
        profile->expected_processors > kVmxCapabilityMaxProcessors ||
        profile->valid_processors > profile->sampled_processors ||
        profile->sampled_processors > profile->expected_processors) {
        return false;
    }
    for (const u32 value : profile->reserved) {
        if (value != 0) return false;
    }

    const auto state = static_cast<NestedRuntimeState>(profile->state);
    const auto reason = static_cast<NestedRuntimeReason>(profile->reason);
    if (state == NestedRuntimeState::NotCollected) {
        return reason == NestedRuntimeReason::None &&
               profile->expected_processors == 0 &&
               profile->sampled_processors == 0 &&
               profile->valid_processors == 0 && profile->generation == 0 &&
               profile->observed_features == 0 &&
               profile->optional_features == 0 &&
               profile->observed_ept_vpid_caps == 0 &&
               profile->inconsistent_features == 0 &&
               profile->inconsistent_ept_vpid_caps == 0;
    }
    if (state == NestedRuntimeState::Observed) {
        return reason == NestedRuntimeReason::EngineNotIntegrated &&
               IsCompleteUniform(*profile) &&
               (profile->observed_features & kNestedRuntimeRequiredFeatures) ==
                   kNestedRuntimeRequiredFeatures &&
               (profile->observed_ept_vpid_caps &
                kNestedRuntimeRequiredEptVpidCaps) ==
                   kNestedRuntimeRequiredEptVpidCaps;
    }
    if (state == NestedRuntimeState::ExecutableCandidate) {
        return reason == NestedRuntimeReason::None &&
               IsCompleteUniform(*profile) &&
               (profile->observed_features & kNestedRuntimeRequiredFeatures) ==
                   kNestedRuntimeRequiredFeatures &&
               (profile->observed_ept_vpid_caps &
                kNestedRuntimeRequiredEptVpidCaps) ==
                   kNestedRuntimeRequiredEptVpidCaps;
    }

    if (reason == NestedRuntimeReason::None ||
        reason == NestedRuntimeReason::EngineNotIntegrated) {
        return false;
    }
    if (reason == NestedRuntimeReason::MatrixInvalid ||
        reason == NestedRuntimeReason::InvalidParameter) {
        return profile->expected_processors == 0 &&
               profile->sampled_processors == 0 &&
               profile->valid_processors == 0 && profile->generation == 0;
    }
    return true;
}

void InitializeNestedRuntimeProfile(NestedRuntimeProfile* profile) {
    if (profile == nullptr) return;
    InitializeProfile(profile);
}

HvStatus ClassifyNestedRuntimeProfile(const NestedRuntimeProfile* profile) {
    if (profile == nullptr) return HvStatus::InvalidParameter;
    if (!IsNestedRuntimeProfileValid(profile)) {
        return HvStatus::RecoveryRequired;
    }
    return profile->state ==
                   static_cast<u32>(NestedRuntimeState::ExecutableCandidate)
               ? HvStatus::Success
               : HvStatus::NestedUnavailable;
}

bool BuildNestedRuntimeProfile(const VmxCapabilityMatrix* matrix,
                               bool engine_integrated,
                               NestedRuntimeProfile* profile) {
    if (profile == nullptr) return false;
    InitializeProfile(profile);
    if (matrix == nullptr) {
        BlockProfile(profile, NestedRuntimeReason::InvalidParameter);
        return false;
    }
    if (!IsVmxCapabilityMatrixValid(matrix)) {
        BlockProfile(profile, NestedRuntimeReason::MatrixInvalid);
        return false;
    }

    profile->expected_processors = matrix->expected_count;
    profile->sampled_processors = matrix->sample_count;
    profile->valid_processors = matrix->valid_count;
    profile->generation = matrix->generation;
    profile->observed_features = matrix->feature_intersection;
    profile->optional_features =
        profile->observed_features & kNestedRuntimeOptionalFeatures;
    profile->observed_ept_vpid_caps = matrix->ept_vpid_intersection;
    profile->inconsistent_features = matrix->inconsistent_features;
    profile->inconsistent_ept_vpid_caps =
        matrix->ept_vpid_union ^ matrix->ept_vpid_intersection;

    const auto matrix_state =
        static_cast<VmxCapabilityMatrixState>(matrix->state);
    if (matrix_state == VmxCapabilityMatrixState::Incomplete ||
        matrix_state == VmxCapabilityMatrixState::Empty) {
        BlockProfile(profile, NestedRuntimeReason::MatrixIncomplete);
        return true;
    }
    if (matrix_state == VmxCapabilityMatrixState::CompleteMixed) {
        BlockProfile(profile, NestedRuntimeReason::MatrixMixed);
        return true;
    }
    if (profile->generation == 0) {
        BlockProfile(profile, NestedRuntimeReason::GenerationInvalid);
        return true;
    }
    if ((profile->observed_features & kNestedRuntimeRequiredFeatures) !=
        kNestedRuntimeRequiredFeatures) {
        BlockProfile(profile, NestedRuntimeReason::RequiredFeatureMissing);
        return true;
    }
    if ((profile->observed_ept_vpid_caps &
         kNestedRuntimeRequiredEptVpidCaps) !=
        kNestedRuntimeRequiredEptVpidCaps) {
        BlockProfile(profile,
                     NestedRuntimeReason::RequiredEptVpidCapabilityMissing);
        return true;
    }
    if (!engine_integrated) {
        profile->state = static_cast<u32>(NestedRuntimeState::Observed);
        profile->reason =
            static_cast<u32>(NestedRuntimeReason::EngineNotIntegrated);
        return true;
    }
    profile->state =
        static_cast<u32>(NestedRuntimeState::ExecutableCandidate);
    profile->reason = static_cast<u32>(NestedRuntimeReason::None);
    return true;
}

}  // namespace knhv
