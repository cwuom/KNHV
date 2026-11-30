#include "test_support.h"

#include "knhv_provider.h"

namespace knhv_tests {
namespace {

knhv::HvProviderRequestV2 Request(knhv::HvLeaseModeV2 mode) {
    knhv::HvProviderRequestV2 request = {};
    request.size = sizeof(request);
    request.version = knhv::kAbiV2Version;
    request.request_id = 0x5632524551554553ULL;
    request.session.client_id = 41U;
    request.session.generation = 7U;
    request.mode = static_cast<knhv::u32>(mode);
    return request;
}

knhv::HvCapabilitySnapshot BootCapabilities() {
    knhv::HvCapabilitySnapshot capabilities =
        knhv::MakeFallbackCapabilitySnapshot(false, false);
    capabilities.feature_bits |= knhv::kCapEpt | knhv::kCapVpid |
                                 knhv::kCapBootL0 | knhv::kCapNestedVmx;
    capabilities.status_flags |= knhv::kFlagNativeVmxReady |
                                 knhv::kFlagBootHandoffVerified |
                                 knhv::kFlagKnhvBootL0Active;
    capabilities.owner_generation = 7U;
    capabilities.boot_generation = 6U;
    return capabilities;
}

void CheckHardwareLeaseIntegrity(
    TestState& state, const knhv::HvOwnerLeaseV2& lease,
    const knhv::HvCapabilitySnapshotV2& capabilities) {
    auto invalid = lease;
    invalid.owner_id = 0;
    Check(state, "hardware lease requires a nonzero owner identity",
          !knhv::IsOwnerLeaseV2Valid(&invalid));
    invalid = lease;
    invalid.generation = 0;
    Check(state, "hardware lease requires a nonzero generation",
          !knhv::IsOwnerLeaseV2Valid(&invalid));
    invalid = lease;
    invalid.flags &= ~knhv::kLeaseFlagExclusive;
    Check(state, "hardware lease requires exclusive ownership",
          !knhv::IsOwnerLeaseV2Valid(&invalid));
    invalid = lease;
    invalid.flags |= knhv::kLeaseFlagSynthetic;
    Check(state, "hardware lease cannot acquire a synthetic flag",
          !knhv::IsOwnerLeaseV2Valid(&invalid));
    invalid = lease;
    invalid.flags |= 1U << 31;
    Check(state, "hardware lease rejects unknown flags",
          !knhv::IsOwnerLeaseV2Valid(&invalid));
    invalid = lease;
    invalid.flags |= knhv::kLeaseFlagReadOnly;
    Check(state, "hardware lease preserves read-only access",
          knhv::LeaseMatchesCapabilityV2(&invalid, &capabilities));

    auto unavailable = capabilities;
    unavailable.state = static_cast<knhv::u32>(
        knhv::HvProviderStateV2::Blocked);
    Check(state, "hardware lease no longer matches a blocked owner",
          !knhv::LeaseMatchesCapabilityV2(&lease, &unavailable));
    unavailable = capabilities;
    unavailable.owner_kind =
        static_cast<knhv::u32>(knhv::HvOwnerKindV2::ExternalL0);
    unavailable.state = static_cast<knhv::u32>(
        knhv::HvProviderStateV2::Conflict);
    Check(state, "hardware lease cannot match an external owner",
          !knhv::LeaseMatchesCapabilityV2(&lease, &unavailable));
}

void CheckV2Shape(TestState& state) {
    knhv::HvCapabilitySnapshot base = BootCapabilities();
    const knhv::HvCapabilitySnapshotV2 snapshot =
        knhv::MakeCapabilitySnapshotV2(&base);
    Check(state, "v2 capability snapshot has a bounded versioned shape",
          snapshot.version == knhv::kAbiV2Version &&
              snapshot.size == sizeof(snapshot) &&
              knhv::IsCapabilitySnapshotV2Valid(&snapshot));

    knhv::HvCapabilitySnapshotV2 future = snapshot;
    future.version = knhv::kAbiV2Version + 1U;
    Check(state, "v2 rejects a future capability version",
          !knhv::IsCapabilitySnapshotV2Valid(&future));

    knhv::HvCapabilitySnapshotV2 truncated = snapshot;
    truncated.size = sizeof(truncated) - 1U;
    Check(state, "v2 rejects a truncated capability buffer",
          !knhv::IsCapabilitySnapshotV2Valid(&truncated));

    knhv::HvCapabilitySnapshotV2 unknown = snapshot;
    unknown.policy_features |= 1ULL << 63;
    Check(state, "v2 rejects unknown policy bits",
          !knhv::IsCapabilitySnapshotV2Valid(&unknown));

    auto synthetic_policy = snapshot;
    synthetic_policy.policy_features |= knhv::kPolicySyntheticOnly;
    Check(state, "hardware owner cannot carry a software-only policy",
          !knhv::IsCapabilitySnapshotV2Valid(&synthetic_policy));
}

void CheckReleaseRequestBounds(TestState& state) {
    knhv::HvReleaseLeaseV2In request{};
    request.size = sizeof(request);
    request.version = knhv::kAbiV2Version;
    request.session = {41U, 7U, 0U};
    request.lease = {sizeof(request.lease), knhv::kAbiV2Version, 42U, 7U,
                     static_cast<knhv::u32>(knhv::HvLeaseModeV2::HardwareL0),
                     knhv::kLeaseFlagExclusive};

    Check(state, "release request accepts the current ABI envelope",
          knhv::IsReleaseLeaseV2RequestValid(request, sizeof(request)));
    auto removed = request;
    removed.lease.mode =
        static_cast<knhv::u32>(knhv::HvLeaseModeV2::SyntheticLab);
    removed.lease.flags = knhv::kLeaseFlagSynthetic;
    Check(state, "release request rejects a removed software lease",
          !knhv::IsReleaseLeaseV2RequestValid(removed, sizeof(removed)));
    Check(state, "release request rejects an incomplete fixed header",
          !knhv::IsReleaseLeaseV2RequestValid(request, sizeof(request) - 1U));

    constexpr knhv::u32 extension_bytes = 8U;
    constexpr knhv::u32 extended_size = sizeof(request) + extension_bytes;
    request.lease.size += extension_bytes;
    Check(state, "release request keeps lease extensions within its declared size",
          !knhv::IsReleaseLeaseV2RequestValid(request, extended_size));

    request.size = extended_size;
    Check(state, "release request accepts a complete extended lease",
          knhv::IsReleaseLeaseV2RequestValid(request, extended_size));
    Check(state, "release request rejects a truncated extended envelope",
          !knhv::IsReleaseLeaseV2RequestValid(request, extended_size - 1U));

    request.lease.size = sizeof(request.lease) - 1U;
    Check(state, "release request still requires the complete lease header",
          !knhv::IsReleaseLeaseV2RequestValid(request, extended_size));
}

void CheckProviderModes(TestState& state) {
    const knhv::HvCapabilitySnapshot boot = BootCapabilities();
    const knhv::HvCapabilitySnapshotV2 boot_v2 =
        knhv::MakeCapabilitySnapshotV2(&boot);
    knhv::HvProviderRequestV2 hardware = Request(
        knhv::HvLeaseModeV2::HardwareL0);
    hardware.flags = knhv::kRequestFlagRequireExclusive;
    hardware.required_hardware_features = knhv::kCapVmx | knhv::kCapEpt;
    knhv::HvProviderResponseV2 response = {};
    Check(state, "v2 grants hardware lease only to the KNHV owner",
          knhv::SelectProviderV2(&hardware, &boot_v2, &response) ==
              knhv::HvStatus::Success &&
              response.provider == knhv::HvProviderKind::BootL0Interposer &&
              response.lease.mode ==
                  static_cast<knhv::u32>(knhv::HvLeaseModeV2::HardwareL0) &&
              response.lease.owner_id == hardware.session.client_id &&
              knhv::LeaseMatchesCapabilityV2(&response.lease, &boot_v2));
    CheckHardwareLeaseIntegrity(state, response.lease, boot_v2);

    knhv::HvCapabilitySnapshot external = boot;
    external.status_flags &= ~(knhv::kFlagKnhvBootL0Active |
                               knhv::kFlagBootHandoffVerified);
    external.status_flags |= knhv::kFlagOuterL0Active;
    const knhv::HvCapabilitySnapshotV2 external_v2 =
        knhv::MakeCapabilitySnapshotV2(&external);
    Check(state, "v2 rejects a competing external L0 owner",
          knhv::SelectProviderV2(&hardware, &external_v2, &response) ==
              knhv::HvStatus::HardwareOwnerConflict);

    knhv::HvCapabilitySnapshot contradictory = boot;
    contradictory.status_flags |= knhv::kFlagSyntheticSnapshot;
    const knhv::HvCapabilitySnapshotV2 contradictory_v2 =
        knhv::MakeCapabilitySnapshotV2(&contradictory);
    Check(state, "v2 rejects contradictory owner flags",
              contradictory_v2.state == static_cast<knhv::u32>(
                                      knhv::HvProviderStateV2::Conflict) &&
              knhv::SelectProviderV2(&hardware, &contradictory_v2, &response) ==
                  knhv::HvStatus::HardwareOwnerConflict);

    knhv::HvCapabilitySnapshot synthetic = boot;
    synthetic.status_flags &= ~(knhv::kFlagKnhvBootL0Active |
                                knhv::kFlagBootHandoffVerified |
                                knhv::kFlagNativeVmxReady);
    synthetic.status_flags |= knhv::kFlagSyntheticSnapshot |
                              knhv::kFlagNestedVmx;
    const knhv::HvCapabilitySnapshotV2 synthetic_v2 =
        knhv::MakeCapabilitySnapshotV2(&synthetic);
    knhv::HvProviderRequestV2 lab = Request(knhv::HvLeaseModeV2::SyntheticLab);
    lab.required_provider_features = knhv::kCapNestedVmx;
    lab.flags = knhv::kRequestFlagReadOnly;
    Check(state, "v2 keeps software snapshots blocked for diagnostics",
          knhv::IsCapabilitySnapshotV2Valid(&synthetic_v2) &&
              synthetic_v2.owner_kind == static_cast<knhv::u32>(
                  knhv::HvOwnerKindV2::SyntheticLab) &&
              synthetic_v2.state == static_cast<knhv::u32>(
                  knhv::HvProviderStateV2::Blocked));
    Check(state, "v2 rejects the removed software provider mode",
          knhv::SelectProviderV2(&lab, &synthetic_v2, &response) ==
              knhv::HvStatus::UnsupportedMode &&
              response.provider == knhv::HvProviderKind::None &&
              response.lease.owner_id == 0 && response.lease.generation == 0);
    Check(state, "software snapshots cannot authorize hardware leases",
          knhv::SelectProviderV2(&hardware, &synthetic_v2, &response) ==
              knhv::HvStatus::NestedUnavailable &&
              response.provider == knhv::HvProviderKind::None &&
              response.lease.owner_id == 0);
    for (const auto state_value : {knhv::HvProviderStateV2::Available,
                                   knhv::HvProviderStateV2::Active}) {
        auto forged = synthetic_v2;
        forged.state = static_cast<knhv::u32>(state_value);
        Check(state, "software snapshots cannot claim an executable state",
              !knhv::IsCapabilitySnapshotV2Valid(&forged));
    }
    const knhv::HvOwnerLeaseV2 removed{
        sizeof(removed), knhv::kAbiV2Version, 41U, 7U,
        static_cast<knhv::u32>(knhv::HvLeaseModeV2::SyntheticLab),
        knhv::kLeaseFlagSynthetic};
    Check(state, "removed software leases cannot validate or match an owner",
          !knhv::IsOwnerLeaseV2Valid(&removed) &&
              !knhv::LeaseMatchesCapabilityV2(&removed, &synthetic_v2));
}

void CheckLegacySoftwareSnapshots(TestState& state) {
    auto capabilities = BootCapabilities();
    capabilities.status_flags |= knhv::kFlagNestedVmx;
    knhv::HvProviderRequest request{};
    request.version = knhv::kAbiVersion;
    request.size = sizeof(request);
    request.mode = knhv::HvMode::CooperativeL1;
    request.identity_verified = 1;
    knhv::HvProviderKind selected = knhv::HvProviderKind::None;
    Check(state, "legacy cooperative selection still requires a KNHV owner",
          knhv::SelectProvider(&request, &capabilities, &selected) ==
              knhv::HvStatus::Success &&
              selected == knhv::HvProviderKind::CooperativeL1);
    request.identity_verified = 0;
    Check(state, "legacy cooperative selection rejects an unverified identity",
          knhv::SelectProvider(&request, &capabilities, &selected) ==
              knhv::HvStatus::NestedUnavailable);
    request.identity_verified = 1;
    capabilities.status_flags |= knhv::kFlagSyntheticSnapshot;
    for (const auto mode : {knhv::HvMode::CooperativeL1,
                            knhv::HvMode::NativeExclusiveBaseline,
                            knhv::HvMode::BootL0Interposer}) {
        request.mode = mode;
        Check(state, "legacy selection rejects synthetic capability snapshots",
              knhv::SelectProvider(&request, &capabilities, &selected) ==
                  knhv::HvStatus::NestedUnavailable &&
                  selected == knhv::HvProviderKind::None);
    }
}

void CheckProviderFuzzEdges(TestState& state) {
    const knhv::HvCapabilitySnapshot base = BootCapabilities();
    const knhv::HvCapabilitySnapshotV2 capabilities =
        knhv::MakeCapabilitySnapshotV2(&base);
    knhv::HvProviderRequestV2 request =
        Request(knhv::HvLeaseModeV2::HardwareL0);
    knhv::HvProviderResponseV2 response = {};
    Check(state, "v2 returns a typed error response for a missing request",
          knhv::SelectProviderV2(nullptr, &capabilities, &response) ==
              knhv::HvStatus::InvalidParameter &&
              response.status == knhv::HvStatus::InvalidParameter &&
              response.size == sizeof(response) && response.request_id == 0U);
    request.version = knhv::kAbiV2Version + 1U;
    Check(state, "v2 rejects a future request version",
          knhv::SelectProviderV2(&request, &capabilities, &response) ==
              knhv::HvStatus::InvalidParameter);
    request = Request(knhv::HvLeaseModeV2::HardwareL0);
    request.size = sizeof(request) - 1U;
    Check(state, "v2 rejects a truncated request",
          knhv::SelectProviderV2(&request, &capabilities, &response) ==
              knhv::HvStatus::InvalidParameter);
    request = Request(knhv::HvLeaseModeV2::HardwareL0);
    request.flags = 1U << 31;
    Check(state, "v2 rejects unknown request flags",
          knhv::SelectProviderV2(&request, &capabilities, &response) ==
              knhv::HvStatus::InvalidParameter);
    request = Request(knhv::HvLeaseModeV2::HardwareL0);
    request.session.client_id = 0;
    Check(state, "v2 cannot grant a lease to an empty client identity",
          knhv::SelectProviderV2(&request, &capabilities, &response) ==
              knhv::HvStatus::InvalidParameter &&
              response.lease.owner_id == 0);
    request = Request(knhv::HvLeaseModeV2::HardwareL0);
    request.session.generation = 0;
    Check(state, "v2 cannot grant a lease to an unbound client generation",
          knhv::SelectProviderV2(&request, &capabilities, &response) ==
              knhv::HvStatus::InvalidParameter &&
              response.lease.owner_id == 0);

    knhv::HvOwnerLeaseV2 lease = {};
    lease.size = sizeof(lease);
    lease.version = knhv::kAbiV2Version;
    lease.owner_id = 41U;
    lease.generation = capabilities.generation + 1U;
    lease.mode = static_cast<knhv::u32>(knhv::HvLeaseModeV2::HardwareL0);
    lease.flags = knhv::kLeaseFlagExclusive;
    Check(state, "v2 rejects a stale lease generation",
          !knhv::LeaseMatchesCapabilityV2(&lease, &capabilities));
}

}  // namespace

void RunProviderV2Contract(TestState& state) {
    CheckV2Shape(state);
    CheckReleaseRequestBounds(state);
    CheckProviderModes(state);
    CheckLegacySoftwareSnapshots(state);
    CheckProviderFuzzEdges(state);
}

}  // namespace knhv_tests
