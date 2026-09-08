#pragma once

#include "knhv_vmx_capability.h"

namespace knhv {

constexpr u32 kNestedRuntimeContractVersion = 1U;
constexpr u32 kNestedRuntimeMaxStructSize = 4096U;

// These features are the minimum physical contract for a future VMCS02 path.
// Observing them does not by itself authorize nested execution.
constexpr u64 kNestedRuntimeRequiredFeatures =
    kVmxFeatureVmx | kVmxFeatureSecondaryControls | kVmxFeatureEpt |
    kVmxFeatureVpid | kVmxFeatureInvept | kVmxFeatureInvvpid |
    kVmxFeatureControlReady;
constexpr u64 kNestedRuntimeOptionalFeatures = kVmxFeatureTscScaling;
constexpr u64 kNestedRuntimeRequiredEptVpidCaps =
    kVmxEptVpidCapBasicEpt | kVmxEptVpidCapFullInvept |
    kVmxEptVpidCapFullInvvpid;

enum class NestedRuntimeState : u32 {
    NotCollected = 0,
    Observed = 1,
    ExecutableCandidate = 2,
    Blocked = 3,
};

enum class NestedRuntimeReason : u32 {
    None = 0,
    InvalidParameter = 1,
    MatrixInvalid = 2,
    MatrixIncomplete = 3,
    MatrixMixed = 4,
    GenerationInvalid = 5,
    RequiredFeatureMissing = 6,
    RequiredEptVpidCapabilityMissing = 7,
    EngineNotIntegrated = 8,
};

#pragma pack(push, 8)

struct NestedRuntimeProfile {
    u32 size;
    u32 version;
    u32 state;
    u32 reason;
    u32 expected_processors;
    u32 sampled_processors;
    u32 valid_processors;
    u32 reserved0;
    u64 generation;
    u64 required_features;
    u64 observed_features;
    u64 optional_features;
    u64 required_ept_vpid_caps;
    u64 observed_ept_vpid_caps;
    u64 inconsistent_features;
    u64 inconsistent_ept_vpid_caps;
    u32 reserved[4];
};

#pragma pack(pop)

bool IsNestedRuntimeProfileValid(const NestedRuntimeProfile* profile);
void InitializeNestedRuntimeProfile(NestedRuntimeProfile* profile);
HvStatus ClassifyNestedRuntimeProfile(const NestedRuntimeProfile* profile);
bool BuildNestedRuntimeProfile(const VmxCapabilityMatrix* matrix,
                               bool engine_integrated,
                               NestedRuntimeProfile* profile);

}  // namespace knhv

#ifdef __cplusplus
static_assert(sizeof(knhv::NestedRuntimeProfile) == 112,
              "nested runtime profile ABI changed");
#endif
