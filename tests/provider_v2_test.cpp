#include "test_support.h"

#include "knhv_provider.h"
#include "resident_probe_session.h"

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

void CheckSyntheticLeaseIdentities(TestState& state, const knhv::HvOwnerLeaseV2& legacy) {
    auto first = legacy;
    auto current = legacy;
    auto last_identity = legacy.owner_id;
    const bool issued = knhv::IssueSyntheticLeaseIdentity(last_identity, first) &&
                        knhv::IssueSyntheticLeaseIdentity(last_identity, current);
    Check(state, "synthetic lease identities change at each successful issuance",
          issued && first.owner_id > legacy.owner_id && current.owner_id > first.owner_id &&
              first.generation == legacy.generation && current.generation == legacy.generation &&
              current.flags == legacy.flags && knhv::IsOwnerLeaseV2Valid(&current));
    Check(state, "legacy and previous lease identities cannot release the current lease",
          !knhv::MatchesIssuedLease(current, legacy) &&
              !knhv::MatchesIssuedLease(current, first) && knhv::MatchesIssuedLease(current, current));

    auto hardware = legacy;
    hardware.mode = static_cast<knhv::u32>(knhv::HvLeaseModeV2::HardwareL0);
    const auto before = last_identity;
    Check(state, "unique synthetic lease issuance cannot alter another provider mode",
          !knhv::IssueSyntheticLeaseIdentity(last_identity, hardware) &&
              hardware.owner_id == legacy.owner_id && last_identity == before);

    auto last = legacy;
    auto next = legacy;
    last_identity = ~knhv::u64{0} - 1U;
    Check(state, "synthetic lease identity exhaustion cannot wrap or alter the old lease",
          knhv::IssueSyntheticLeaseIdentity(last_identity, last) && last.owner_id == ~knhv::u64{0} &&
              !knhv::IssueSyntheticLeaseIdentity(last_identity, next) &&
              last_identity == last.owner_id && knhv::MatchesIssuedLease(next, legacy));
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
}

void CheckReleaseRequestBounds(TestState& state) {
    knhv::HvReleaseLeaseV2In request{};
    request.size = sizeof(request);
    request.version = knhv::kAbiV2Version;
    request.session = {41U, 7U, 0U};
    request.lease = {sizeof(request.lease), knhv::kAbiV2Version, 42U, 7U,
                     static_cast<knhv::u32>(knhv::HvLeaseModeV2::SyntheticLab),
                     knhv::kLeaseFlagSynthetic};

    Check(state, "release request accepts the current ABI envelope",
          knhv::IsReleaseLeaseV2RequestValid(request, sizeof(request)));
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
              knhv::LeaseMatchesCapabilityV2(&response.lease, &boot_v2));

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
    Check(state, "v2 marks the software lease as synthetic",
          knhv::SelectProviderV2(&lab, &synthetic_v2, &response) ==
              knhv::HvStatus::Success &&
              response.lease.owner_id == lab.session.client_id &&
              (response.lease.flags & knhv::kLeaseFlagSynthetic) != 0 &&
              !knhv::LeaseMatchesCapabilityV2(&response.lease, &boot_v2));
    CheckSyntheticLeaseIdentities(state, response.lease);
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
    CheckProviderFuzzEdges(state);
}

}  // namespace knhv_tests
