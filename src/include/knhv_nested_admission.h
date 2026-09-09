#pragma once

#include "knhv_nested_runtime.h"

namespace knhv {

constexpr u32 kNestedLayerContractVersion = 1U;
constexpr u32 kNestedLayerMaxStructSize = 4096U;
constexpr u32 kNestedLayerMaxDepth = 8U;

constexpr u32 kNestedLayerEngineReady = 1U << 0;
constexpr u32 kNestedLayerForwardsNested = 1U << 1;
constexpr u32 kNestedLayerSynthetic = 1U << 2;
constexpr u32 kNestedLayerKnownFlagMask =
    kNestedLayerEngineReady | kNestedLayerForwardsNested |
    kNestedLayerSynthetic;

constexpr u32 kNestedAdmissionAllowSynthetic = 1U << 0;
constexpr u32 kNestedAdmissionKnownFlagMask = kNestedAdmissionAllowSynthetic;
constexpr u32 kNestedAdmissionDecisionSynthetic = 1U << 0;
// management-only admission exposes VMX state-management operations while
// VMCS02 entry is still disabled
constexpr u32 kNestedAdmissionDecisionManagementOnly = 1U << 1;
constexpr u32 kNestedAdmissionDecisionKnownFlagMask =
    kNestedAdmissionDecisionSynthetic |
    kNestedAdmissionDecisionManagementOnly;

enum class NestedAdmissionState : u32 {
    Invalid = 0,
    Admitted = 1,
    Blocked = 2,
};

enum class NestedAdmissionReason : u32 {
    None = 0,
    InvalidParameter = 1,
    EngineNotIntegrated = 2,
    ParentNotForwarding = 3,
    GenerationMismatch = 4,
    DepthInvalid = 5,
    FeatureMissing = 6,
    EptVpidCapabilityMissing = 7,
    SyntheticNotAllowed = 8,
};

#pragma pack(push, 8)

struct NestedLayerOffer {
    u32 size;
    u32 version;
    u32 layer;
    u32 flags;
    u64 generation;
    u64 exposed_features;
    u64 forwarded_features;
    u64 exposed_ept_vpid_caps;
    u64 forwarded_ept_vpid_caps;
    u32 reserved[4];
};

struct NestedAdmissionRequest {
    u32 size;
    u32 version;
    u32 child_layer;
    u32 flags;
    u64 expected_generation;
    u64 required_features;
    u64 required_ept_vpid_caps;
    u64 reserved[2];
};

struct NestedAdmissionDecision {
    u32 size;
    u32 version;
    u32 state;
    u32 reason;
    u32 child_layer;
    u32 flags;
    u64 generation;
    u64 effective_features;
    u64 effective_ept_vpid_caps;
    u64 reserved[2];
};

#pragma pack(pop)

bool IsNestedLayerOfferValid(const NestedLayerOffer* offer);
bool IsNestedAdmissionRequestValid(const NestedAdmissionRequest* request);
bool IsNestedAdmissionDecisionValid(const NestedAdmissionDecision* decision);
bool IsNestedAdmissionFeatureGranted(
    const NestedAdmissionDecision* decision, u64 required_features,
    u64 required_ept_vpid_caps);

bool BuildNestedLayerOfferFromProfile(const NestedRuntimeProfile* profile,
                                      u32 layer, bool forwards_nested,
                                      bool synthetic,
                                      NestedLayerOffer* offer);

// this marks a software-only laboratory path and cannot grant hardware VMX
bool BuildSyntheticNestedAdmission(u64 generation,
                                   NestedAdmissionDecision* decision);

// this grants only the VMX management subset; VMLAUNCH and VMRESUME remain
// blocked until a physical VMCS02 engine is bound to the vCPU
bool BuildManagementNestedAdmission(u64 generation, u64 effective_features,
                                    u64 effective_ept_vpid_caps,
                                    NestedAdmissionDecision* decision);

NestedAdmissionState EvaluateNestedAdmission(
    const NestedLayerOffer* offer, const NestedAdmissionRequest* request,
    NestedAdmissionDecision* decision);

}  // namespace knhv

#ifdef __cplusplus
static_assert(sizeof(knhv::NestedLayerOffer) == 72,
              "nested layer offer ABI changed");
static_assert(sizeof(knhv::NestedAdmissionRequest) == 56,
              "nested admission request ABI changed");
static_assert(sizeof(knhv::NestedAdmissionDecision) == 64,
              "nested admission decision ABI changed");
#endif
