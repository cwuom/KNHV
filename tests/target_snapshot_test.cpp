#include "test_support.h"

#include "knhv_target_snapshot.h"
#include "knhv_target_snapshot_codec.h"

#include <array>
#include <cstdint>
#include <string>

namespace knhv_tests {
namespace {

void FillDigest(knhv::u8 (&digest)[32], knhv::u8 value) {
    for (knhv::u8& byte : digest) byte = value;
}

knhv::VmxControlCapability PairCapability(std::uint32_t allowed) {
    knhv::VmxControlCapability capability{};
    capability.size = sizeof(capability);
    capability.version = knhv::kVmxCapabilityContractVersion;
    capability.encoding = static_cast<std::uint32_t>(
        knhv::VmxControlEncoding::Pair32);
    capability.allowed_one = allowed;
    return capability;
}

knhv::VmxControlCapability TertiaryCapability(std::uint64_t allowed) {
    knhv::VmxControlCapability capability{};
    capability.size = sizeof(capability);
    capability.version = knhv::kVmxCapabilityContractVersion;
    capability.encoding = static_cast<std::uint32_t>(
        knhv::VmxControlEncoding::AllowedOne64);
    capability.allowed_one = allowed;
    return capability;
}

knhv::CpuMatrixSample MakeCpuSample(std::uint32_t index) {
    knhv::CpuMatrixSample sample{};
    sample.size = sizeof(sample);
    sample.version = knhv::kCpuMatrixContractVersion;
    sample.logical_index = index;
    sample.processor_number = index;
    sample.status = knhv::kCpuMatrixSampleCollected;
    sample.feature_flags = knhv::kCpuMatrixFeatureVmx |
                           knhv::kCpuMatrixFeatureInvariantTsc;
    sample.leaf1_ecx = 1U << 5U;
    sample.extended_leaf7_edx = 1U << 8U;
    sample.max_basic_leaf = 0x1FU;
    sample.max_extended_leaf = 0x80000008U;
    sample.leaf7_max_subleaf = 2U;
    sample.physical_address_bits = 48U;
    sample.linear_address_bits = 57U;
    sample.vendor_ebx = 0x756E6547U;
    sample.vendor_ecx = 0x6C65746EU;
    sample.vendor_edx = 0x49656E69U;
    return sample;
}

knhv::VmxCapabilitySample MakeVmxSample(std::uint32_t index,
                                        std::uint64_t generation) {
    knhv::VmxCapabilitySample sample{};
    sample.size = sizeof(sample);
    sample.version = knhv::kVmxCapabilityContractVersion;
    sample.logical_index = index;
    sample.processor_number = index;
    sample.status = knhv::kVmxCapabilitySampleCollected;
    sample.generation = generation;
    sample.vmx_basic = 1ULL | knhv::kVmxBasicTrueControls |
                       (4096ULL << 32U) | (6ULL << 50U);
    sample.feature_control = knhv::kVmxFeatureControlLock |
                             knhv::kVmxFeatureControlVmxonOutsideSmx;
    sample.ept_vpid_cap = knhv::kVmxEptVpidCapBasicEpt |
                          knhv::kVmxEptVpidCapFullInvept |
                          knhv::kVmxEptVpidCapFullInvvpid;
    sample.pin_controls = PairCapability(0xFFFFFFFFU);
    sample.primary_controls = PairCapability(0xFFFFFFFFU);
    sample.secondary_controls = PairCapability(0xFFFFFFFFU);
    sample.tertiary_controls = TertiaryCapability(~0ULL);
    sample.exit_controls = PairCapability(0xFFFFFFFFU);
    sample.entry_controls = PairCapability(0xFFFFFFFFU);
    sample.cr0_fixed1 = ~0ULL;
    sample.cr4_fixed1 = ~0ULL;
    return sample;
}

knhv::OwnerObservation MakeOwnerObservation(knhv::HvOwnerKindV2 owner,
                                             knhv::HvProviderStateV2 state,
                                             std::uint64_t generation) {
    knhv::OwnerObservation observation{};
    observation.size = sizeof(observation);
    observation.version = knhv::kOwnerObservationContractVersion;
    observation.cpuid_hypervisor = static_cast<std::uint32_t>(
        owner == knhv::HvOwnerKindV2::ExternalL0
            ? knhv::OwnerEvidenceState::Present
            : knhv::OwnerEvidenceState::Clear);
    observation.windows_hypervisor = static_cast<std::uint32_t>(
        owner == knhv::HvOwnerKindV2::WhpManaged
            ? knhv::OwnerEvidenceState::Present
            : knhv::OwnerEvidenceState::Clear);
    observation.vbs = static_cast<std::uint32_t>(
        knhv::OwnerEvidenceState::Clear);
    observation.hvci = static_cast<std::uint32_t>(
        knhv::OwnerEvidenceState::Clear);
    observation.whp_available = static_cast<std::uint32_t>(
        owner == knhv::HvOwnerKindV2::WhpManaged
            ? knhv::OwnerEvidenceState::Present
            : knhv::OwnerEvidenceState::Clear);
    observation.provider_device = static_cast<std::uint32_t>(
        knhv::OwnerEvidenceState::Present);
    observation.boot_handoff = static_cast<std::uint32_t>(
        owner == knhv::HvOwnerKindV2::KnhvBootL0
            ? knhv::OwnerEvidenceState::Present
            : knhv::OwnerEvidenceState::Clear);
    observation.provider_owner = static_cast<std::uint32_t>(owner);
    observation.provider_state = static_cast<std::uint32_t>(state);
    observation.generation = generation;
    return observation;
}

knhv::TargetEvidenceSnapshot MakeSnapshot(
    knhv::TargetEvidenceProfile profile,
    knhv::TargetEvidenceStage stage = knhv::TargetEvidenceStage::Release,
    knhv::TargetEvidenceVerdict verdict =
        knhv::TargetEvidenceVerdict::Pass) {
    knhv::TargetEvidenceSnapshot snapshot{};
    snapshot.size = sizeof(snapshot);
    snapshot.version = knhv::kTargetEvidenceSnapshotContractVersion;
    snapshot.profile = static_cast<std::uint32_t>(profile);
    snapshot.stage = static_cast<std::uint32_t>(stage);
    snapshot.verdict = static_cast<std::uint32_t>(verdict);
    snapshot.generation = 19U;
    snapshot.started_tsc = 100U;
    snapshot.ended_tsc = 200U;
    if (profile == knhv::TargetEvidenceProfile::SyntheticLab) {
        snapshot.flags |= knhv::kTargetEvidenceSnapshotFlagSynthetic;
    }
    return snapshot;
}

void AddCommonHashes(knhv::TargetEvidenceSnapshot& snapshot) {
    FillDigest(snapshot.build_id, 2U);
    FillDigest(snapshot.artifact_hash, 3U);
    FillDigest(snapshot.capability_hash, 4U);
    FillDigest(snapshot.manifest_hash, 5U);
}

knhv::TargetEvidenceSnapshot MakeSyntheticRelease() {
    auto snapshot = MakeSnapshot(knhv::TargetEvidenceProfile::SyntheticLab);
    snapshot.flags |= knhv::kTargetEvidenceSnapshotFlagOwnerObservation |
                      knhv::kTargetEvidenceSnapshotFlagOwnerGate |
                      knhv::kTargetEvidenceSnapshotFlagArtifacts |
                      knhv::kTargetEvidenceSnapshotFlagSourceClean |
                      knhv::kTargetEvidenceSnapshotFlagTimeSynchronized |
                      knhv::kTargetEvidenceSnapshotFlagTelemetry |
                      knhv::kTargetEvidenceSnapshotFlagRecoveryReady |
                      knhv::kTargetEvidenceSnapshotFlagSignature |
                      knhv::kTargetEvidenceSnapshotFlagNoCriticalFaults |
                      knhv::kTargetEvidenceSnapshotFlagPerformance |
                      knhv::kTargetEvidenceSnapshotFlagWarningsClear |
                      knhv::kTargetEvidenceSnapshotFlagAllowPrivateTestRoot;
    snapshot.artifact_count = 1U;
    FillDigest(snapshot.build_id, 2U);
    FillDigest(snapshot.artifact_hash, 3U);
    FillDigest(snapshot.manifest_hash, 5U);
    snapshot.owner_observation = MakeOwnerObservation(
        knhv::HvOwnerKindV2::SyntheticLab,
        knhv::HvProviderStateV2::Active, snapshot.generation);
    knhv::EvaluateOwnerGate(&snapshot.owner_observation, &snapshot.owner_gate);
    snapshot.signature.size = sizeof(snapshot.signature);
    snapshot.signature.version =
        knhv::kTargetEvidenceSignatureContractVersion;
    snapshot.signature.status = static_cast<std::uint32_t>(
        knhv::TargetEvidenceSignatureStatus::PrivateTestRoot);
    snapshot.signature.wintrust_status = 1U;
    snapshot.signature.result_flags =
        knhv::kTargetEvidenceSignatureResultPrivateRootAccepted;
    return snapshot;
}

knhv::TargetEvidenceSnapshot MakeNativeCapability(
    const std::array<knhv::CpuMatrixSample, 2>& cpu_samples,
    const std::array<knhv::VmxCapabilitySample, 2>& vmx_samples) {
    auto snapshot = MakeSnapshot(knhv::TargetEvidenceProfile::NativeIntelL0,
                                 knhv::TargetEvidenceStage::Capability);
    snapshot.flags |= knhv::kTargetEvidenceSnapshotFlagCpuMatrix |
                      knhv::kTargetEvidenceSnapshotFlagVmxMatrix |
                      knhv::kTargetEvidenceSnapshotFlagHardwareEvidence;
    snapshot.cpu_matrix = {};
    snapshot.vmx_matrix = {};
    knhv::BuildCpuMatrixSummary(cpu_samples.data(),
                                static_cast<std::uint32_t>(cpu_samples.size()),
                                static_cast<std::uint32_t>(cpu_samples.size()),
                                &snapshot.cpu_matrix);
    knhv::BuildVmxCapabilityMatrix(
        vmx_samples.data(), static_cast<std::uint32_t>(vmx_samples.size()),
        static_cast<std::uint32_t>(vmx_samples.size()), &snapshot.vmx_matrix);
    FillDigest(snapshot.machine_id, 1U);
    FillDigest(snapshot.capability_hash, 4U);
    return snapshot;
}

knhv::TargetEvidenceSnapshot MakeNativeRelease(
    const std::array<knhv::CpuMatrixSample, 2>& cpu_samples,
    const std::array<knhv::VmxCapabilitySample, 2>& vmx_samples) {
    auto snapshot = MakeSnapshot(knhv::TargetEvidenceProfile::NativeIntelL0);
    snapshot.flags |= knhv::kTargetEvidenceSnapshotFlagCpuMatrix |
                      knhv::kTargetEvidenceSnapshotFlagVmxMatrix |
                      knhv::kTargetEvidenceSnapshotFlagOwnerObservation |
                      knhv::kTargetEvidenceSnapshotFlagOwnerGate |
                      knhv::kTargetEvidenceSnapshotFlagHardwareEvidence |
                      knhv::kTargetEvidenceSnapshotFlagArtifacts |
                      knhv::kTargetEvidenceSnapshotFlagSourceClean |
                      knhv::kTargetEvidenceSnapshotFlagTimeSynchronized |
                      knhv::kTargetEvidenceSnapshotFlagTelemetry |
                      knhv::kTargetEvidenceSnapshotFlagRecoveryReady |
                      knhv::kTargetEvidenceSnapshotFlagSignature |
                      knhv::kTargetEvidenceSnapshotFlagKdConnected |
                      knhv::kTargetEvidenceSnapshotFlagDeviceProfiles |
                      knhv::kTargetEvidenceSnapshotFlagPerformance |
                      knhv::kTargetEvidenceSnapshotFlagNoCriticalFaults |
                      knhv::kTargetEvidenceSnapshotFlagWarningsClear;
    snapshot.artifact_count = 2U;
    knhv::BuildCpuMatrixSummary(cpu_samples.data(),
                                static_cast<std::uint32_t>(cpu_samples.size()),
                                static_cast<std::uint32_t>(cpu_samples.size()),
                                &snapshot.cpu_matrix);
    knhv::BuildVmxCapabilityMatrix(
        vmx_samples.data(), static_cast<std::uint32_t>(vmx_samples.size()),
        static_cast<std::uint32_t>(vmx_samples.size()), &snapshot.vmx_matrix);
    snapshot.owner_observation = MakeOwnerObservation(
        knhv::HvOwnerKindV2::KnhvBootL0, knhv::HvProviderStateV2::Active,
        snapshot.generation);
    knhv::EvaluateOwnerGate(&snapshot.owner_observation, &snapshot.owner_gate);
    FillDigest(snapshot.machine_id, 1U);
    AddCommonHashes(snapshot);
    snapshot.signature.size = sizeof(snapshot.signature);
    snapshot.signature.version =
        knhv::kTargetEvidenceSignatureContractVersion;
    snapshot.signature.status = static_cast<std::uint32_t>(
        knhv::TargetEvidenceSignatureStatus::Trusted);
    return snapshot;
}

void CheckAbiAndText(TestState& state) {
    Check(state, "target snapshot ABI is fixed",
          sizeof(knhv::TargetEvidenceSnapshot) == 544U &&
              sizeof(knhv::TargetEvidenceSnapshotResult) == 280U);
    const std::array<knhv::TargetEvidenceSnapshotStatus, 12> statuses = {
        knhv::TargetEvidenceSnapshotStatus::Success,
        knhv::TargetEvidenceSnapshotStatus::InvalidArgument,
        knhv::TargetEvidenceSnapshotStatus::CpuEvidenceInvalid,
        knhv::TargetEvidenceSnapshotStatus::VmxEvidenceInvalid,
        knhv::TargetEvidenceSnapshotStatus::OwnerEvidenceInvalid,
        knhv::TargetEvidenceSnapshotStatus::GenerationMismatch,
        knhv::TargetEvidenceSnapshotStatus::CoverageIncomplete,
        knhv::TargetEvidenceSnapshotStatus::ProfileMismatch,
        knhv::TargetEvidenceSnapshotStatus::TimestampInvalid,
        knhv::TargetEvidenceSnapshotStatus::ArtifactEvidenceMissing,
        knhv::TargetEvidenceSnapshotStatus::SignatureEvidenceMissing,
        knhv::TargetEvidenceSnapshotStatus::WriterRejected};
    bool named = true;
    for (const auto status : statuses) {
        named = named && std::string(
                             knhv::TargetEvidenceSnapshotStatusText(status)) !=
                         "unknown";
    }
    Check(state, "target snapshot statuses have stable text", named);
}

void CheckSyntheticPath(TestState& state) {
    auto snapshot = MakeSyntheticRelease();
    knhv::TargetEvidenceSnapshotResult result{};
    Check(state, "offline software fixture retains a blocked owner gate",
          snapshot.owner_gate.action == static_cast<std::uint32_t>(
              knhv::OwnerGateAction::Block) &&
              snapshot.owner_gate.status == knhv::HvStatus::NestedUnavailable &&
              snapshot.owner_gate.reason == static_cast<std::uint32_t>(
                  knhv::OwnerGateReason::ProviderUnavailable) &&
              snapshot.owner_gate.flags == 0 &&
              snapshot.owner_gate.generation == snapshot.generation);
    Check(state, "synthetic snapshot reaches the manifest writer",
          knhv::IsTargetEvidenceSnapshotValid(&snapshot, nullptr, 0U, nullptr,
                                              0U) &&
              knhv::BuildTargetEvidenceManifestFromSnapshot(
                  &snapshot, nullptr, 0U, nullptr, 0U, &result) &&
              result.status == static_cast<std::uint32_t>(
                                   knhv::TargetEvidenceSnapshotStatus::Success) &&
              result.writer_status == static_cast<std::uint32_t>(
                                          knhv::TargetEvidenceWriterStatus::
                                              Success) &&
              knhv::IsTargetEvidenceSnapshotResultValid(&result) &&
              result.manifest.profile == snapshot.profile &&
              (result.manifest.flags &
               knhv::kTargetEvidenceFlagHardwareTarget) == 0);

    auto hardware = snapshot;
    hardware.flags |= knhv::kTargetEvidenceSnapshotFlagHardwareEvidence;
    Check(state, "synthetic snapshot rejects a hardware claim",
          knhv::ValidateTargetEvidenceSnapshot(&hardware, nullptr, 0U, nullptr,
                                               0U) ==
              knhv::TargetEvidenceSnapshotStatus::ProfileMismatch);
}

void CheckSyntheticFixtureRoundTrip(TestState& state) {
    const auto source = MakeSyntheticRelease();
    constexpr auto capacity = knhv::kTargetEvidenceSnapshotWireHeaderSize +
        sizeof(knhv::TargetEvidenceSnapshot) +
        knhv::kTargetEvidenceSnapshotWireDigestSize;
    std::array<knhv::u8, capacity> encoded{};
    knhv::u32 written = 0;
    const auto encoded_status = knhv::EncodeTargetEvidenceSnapshotPackage(
        &source, nullptr, 0, nullptr, 0, encoded.data(),
        static_cast<knhv::u32>(encoded.size()), &written);
    knhv::TargetEvidenceSnapshot decoded{};
    knhv::u32 cpu_count = 0, vmx_count = 0;
    const auto decoded_status = knhv::DecodeTargetEvidenceSnapshotPackage(
        encoded.data(), written, &decoded, nullptr, 0, &cpu_count,
        nullptr, 0, &vmx_count);
    Check(state, "labeled offline fixture round-trips with a blocked owner gate",
          encoded_status == knhv::TargetEvidenceSnapshotCodecStatus::Success &&
              decoded_status == knhv::TargetEvidenceSnapshotCodecStatus::Success &&
              written == encoded.size() && cpu_count == 0 && vmx_count == 0 &&
              decoded.profile == source.profile &&
              (decoded.flags & knhv::kTargetEvidenceSnapshotFlagSynthetic) != 0 &&
              (decoded.flags &
               knhv::kTargetEvidenceSnapshotFlagHardwareEvidence) == 0 &&
              decoded.owner_gate.action == static_cast<std::uint32_t>(
                  knhv::OwnerGateAction::Block) &&
              decoded.owner_gate.status == knhv::HvStatus::NestedUnavailable &&
              decoded.owner_gate.reason == static_cast<std::uint32_t>(
                  knhv::OwnerGateReason::ProviderUnavailable) &&
              decoded.owner_gate.flags == 0 &&
              decoded.owner_gate.generation == source.generation);
}

void CheckSyntheticFixtureRejection(TestState& state) {
    const auto source = MakeSyntheticRelease();
    auto forged = source;
    forged.owner_gate.action = static_cast<std::uint32_t>(
        knhv::OwnerGateAction::UseSynthetic);
    forged.owner_gate.status = knhv::HvStatus::Success;
    forged.owner_gate.reason = static_cast<std::uint32_t>(
        knhv::OwnerGateReason::SyntheticFallback);
    forged.owner_gate.flags = knhv::kOwnerGateFlagFallback;
    Check(state, "offline fixture rejects the old successful software gate",
          knhv::ValidateTargetEvidenceSnapshot(
              &forged, nullptr, 0, nullptr, 0) ==
              knhv::TargetEvidenceSnapshotStatus::OwnerEvidenceInvalid);

    auto relabeled = source;
    relabeled.profile = static_cast<std::uint32_t>(
        knhv::TargetEvidenceProfile::NativeIntelL0);
    relabeled.flags &= ~(knhv::kTargetEvidenceSnapshotFlagSynthetic |
                         knhv::kTargetEvidenceSnapshotFlagAllowPrivateTestRoot);
    relabeled.flags |= knhv::kTargetEvidenceSnapshotFlagHardwareEvidence;
    Check(state, "native profile rejects a relabeled offline software fixture",
          knhv::ValidateTargetEvidenceSnapshot(
              &relabeled, nullptr, 0, nullptr, 0) ==
              knhv::TargetEvidenceSnapshotStatus::ProfileMismatch);
}

void CheckMatrixPath(TestState& state) {
    const std::array<knhv::CpuMatrixSample, 2> cpu_samples = {
        MakeCpuSample(0U), MakeCpuSample(1U)};
    const std::array<knhv::VmxCapabilitySample, 2> vmx_samples = {
        MakeVmxSample(0U, 19U), MakeVmxSample(1U, 19U)};
    auto snapshot = MakeNativeCapability(cpu_samples, vmx_samples);
    knhv::TargetEvidenceSnapshotResult result{};
    Check(state, "native capability snapshot verifies both sample sets",
          knhv::IsTargetEvidenceSnapshotValid(
              &snapshot, cpu_samples.data(),
              static_cast<std::uint32_t>(cpu_samples.size()),
              vmx_samples.data(),
              static_cast<std::uint32_t>(vmx_samples.size())) &&
              knhv::BuildTargetEvidenceManifestFromSnapshot(
                  &snapshot, cpu_samples.data(),
                  static_cast<std::uint32_t>(cpu_samples.size()),
                  vmx_samples.data(),
                  static_cast<std::uint32_t>(vmx_samples.size()), &result) &&
              result.status == static_cast<std::uint32_t>(
                                   knhv::TargetEvidenceSnapshotStatus::Success) &&
              (result.manifest.flags &
               knhv::kTargetEvidenceFlagCapabilityComplete) != 0U);

    auto raw_without_vmx = cpu_samples;
    raw_without_vmx[1].leaf1_ecx &= ~(1U << 5U);
    Check(state, "snapshot rejects a VMX claim contradicted by one processor's raw CPUID",
          !knhv::BuildTargetEvidenceManifestFromSnapshot(
              &snapshot, raw_without_vmx.data(), 2U, vmx_samples.data(), 2U, &result) &&
              result.status == static_cast<std::uint32_t>(
                  knhv::TargetEvidenceSnapshotStatus::CpuEvidenceInvalid));

    auto cpu_tampered = snapshot;
    cpu_tampered.cpu_matrix.feature_union |= 1ULL << 63;
    Check(state, "snapshot rejects a forged CPU summary",
          knhv::ValidateTargetEvidenceSnapshot(
              &cpu_tampered, cpu_samples.data(),
              static_cast<std::uint32_t>(cpu_samples.size()), vmx_samples.data(),
              static_cast<std::uint32_t>(vmx_samples.size())) ==
              knhv::TargetEvidenceSnapshotStatus::CpuEvidenceInvalid);

    auto vmx_tampered = snapshot;
    vmx_tampered.vmx_matrix.generation = 20U;
    Check(state, "snapshot rejects a forged VMX summary",
          knhv::ValidateTargetEvidenceSnapshot(
              &vmx_tampered, cpu_samples.data(),
              static_cast<std::uint32_t>(cpu_samples.size()), vmx_samples.data(),
              static_cast<std::uint32_t>(vmx_samples.size())) ==
              knhv::TargetEvidenceSnapshotStatus::VmxEvidenceInvalid);

    Check(state, "snapshot requires raw samples for a present CPU matrix",
          knhv::ValidateTargetEvidenceSnapshot(&snapshot, nullptr, 0U,
                                               vmx_samples.data(),
                                               static_cast<std::uint32_t>(
                                                   vmx_samples.size())) ==
              knhv::TargetEvidenceSnapshotStatus::CpuEvidenceInvalid);

    auto stale = snapshot;
    stale.generation = 20U;
    Check(state, "snapshot binds VMX evidence to one generation",
          knhv::ValidateTargetEvidenceSnapshot(
              &stale, cpu_samples.data(),
              static_cast<std::uint32_t>(cpu_samples.size()), vmx_samples.data(),
              static_cast<std::uint32_t>(vmx_samples.size())) ==
              knhv::TargetEvidenceSnapshotStatus::GenerationMismatch);

    auto previous = vmx_samples;
    --previous[1].generation;
    auto legacy = snapshot;
    legacy.verdict = static_cast<std::uint32_t>(knhv::TargetEvidenceVerdict::Blocked);
    legacy.vmx_matrix.state =
        static_cast<std::uint32_t>(knhv::VmxCapabilityMatrixState::CompleteMixed);
    legacy.vmx_matrix.flags &= ~knhv::kVmxMatrixIdentityUniform;
    Check(state, "blocked snapshot rejects a previous generation hidden in a mixed matrix",
          knhv::ValidateTargetEvidenceSnapshot(
              &legacy, cpu_samples.data(), 2U, previous.data(), 2U) ==
              knhv::TargetEvidenceSnapshotStatus::VmxEvidenceInvalid);
}

void CheckCrossMatrixCoverage(TestState& state) {
    const std::array<knhv::CpuMatrixSample, 2> cpu_samples = {
        MakeCpuSample(0U), MakeCpuSample(1U)};
    const std::array<knhv::VmxCapabilitySample, 2> vmx_samples = {
        MakeVmxSample(0U, 19U), MakeVmxSample(1U, 19U)};
    using Status = knhv::TargetEvidenceSnapshotStatus;

    auto other_index = vmx_samples;
    other_index[1].logical_index = 2U;
    const auto mismatched = MakeNativeCapability(cpu_samples, other_index);
    knhv::TargetEvidenceSnapshotResult result{};
    Check(state, "different logical processor sets cannot produce a manifest",
          !knhv::BuildTargetEvidenceManifestFromSnapshot(
              &mismatched, cpu_samples.data(), 2U, other_index.data(), 2U,
              &result) &&
              result.status == static_cast<std::uint32_t>(
                                   Status::CoverageIncomplete));

    auto sparse_cpu = cpu_samples;
    sparse_cpu[1].logical_index = 2U;
    auto sparse = MakeNativeCapability(sparse_cpu, other_index);
    Check(state, "matching sparse processor indices cannot prove complete native coverage",
          knhv::ValidateTargetEvidenceSnapshot(
              &sparse, sparse_cpu.data(), 2U, other_index.data(), 2U) ==
              Status::CoverageIncomplete);
    sparse.verdict = static_cast<std::uint32_t>(knhv::TargetEvidenceVerdict::Blocked);
    Check(state, "blocked evidence retains sparse samples without a complete capability flag",
          knhv::BuildTargetEvidenceManifestFromSnapshot(
              &sparse, sparse_cpu.data(), 2U, other_index.data(), 2U, &result) &&
              (result.manifest.flags & knhv::kTargetEvidenceFlagCapabilityComplete) == 0U);

    auto remapped = vmx_samples;
    remapped[0].processor_number = 1U;
    remapped[1].processor_number = 0U;
    auto snapshot = MakeNativeCapability(cpu_samples, remapped);
    Check(state, "snapshot rejects a different index-to-slot mapping",
          knhv::ValidateTargetEvidenceSnapshot(
              &snapshot, cpu_samples.data(), 2U, remapped.data(), 2U) ==
              Status::CoverageIncomplete);

    remapped = vmx_samples;
    remapped[1].processor_group = 1U;
    snapshot = MakeNativeCapability(cpu_samples, remapped);
    Check(state, "snapshot rejects a different processor group",
          knhv::ValidateTargetEvidenceSnapshot(
              &snapshot, cpu_samples.data(), 2U, remapped.data(), 2U) ==
              Status::CoverageIncomplete);

    snapshot = MakeNativeCapability(cpu_samples, vmx_samples);
    knhv::BuildVmxCapabilityMatrix(vmx_samples.data(), 1U, 1U,
                                    &snapshot.vmx_matrix);
    Check(state, "snapshot rejects different complete processor counts",
          knhv::ValidateTargetEvidenceSnapshot(
              &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 1U) ==
              Status::CoverageIncomplete);

    auto missing_vmx = cpu_samples;
    for (auto& sample : missing_vmx) {
        sample.feature_flags &= ~knhv::kCpuMatrixFeatureVmx;
        sample.leaf1_ecx &= ~(1U << 5U);
    }
    snapshot = MakeNativeCapability(missing_vmx, vmx_samples);
    Check(state, "native VMX coverage requires CPUID VMX support",
          knhv::ValidateTargetEvidenceSnapshot(
              &snapshot, missing_vmx.data(), 2U, vmx_samples.data(), 2U) ==
              Status::CoverageIncomplete);

    auto grouped_cpu = cpu_samples;
    grouped_cpu[1].processor_group = 1U;
    grouped_cpu[1].processor_number = 11U;
    auto reordered = vmx_samples;
    reordered[0] = vmx_samples[1];
    reordered[0].processor_group = 1U;
    reordered[0].processor_number = 11U;
    reordered[1] = vmx_samples[0];
    snapshot = MakeNativeCapability(grouped_cpu, reordered);
    Check(state, "snapshot accepts reordered samples with sparse group-local processor numbers",
          knhv::ValidateTargetEvidenceSnapshot(
              &snapshot, grouped_cpu.data(), 2U, reordered.data(), 2U) ==
              Status::Success);

    snapshot = mismatched;
    snapshot.verdict =
        static_cast<std::uint32_t>(knhv::TargetEvidenceVerdict::Blocked);
    Check(state, "blocked snapshot preserves unmatched diagnostic samples",
          knhv::ValidateTargetEvidenceSnapshot(
              &snapshot, cpu_samples.data(), 2U, other_index.data(), 2U) ==
              Status::Success);
    Check(state, "blocked manifest omits capability flag for unmatched samples",
          knhv::BuildTargetEvidenceManifestFromSnapshot(
              &snapshot, cpu_samples.data(), 2U, other_index.data(), 2U,
              &result) &&
              (result.manifest.flags &
               knhv::kTargetEvidenceFlagCapabilityComplete) == 0U);
}

void CheckNativeFirmwareCapability(TestState& state) {
    const std::array<knhv::CpuMatrixSample, 2> cpu_samples = {
        MakeCpuSample(0U), MakeCpuSample(1U)};
    using Status = knhv::TargetEvidenceSnapshotStatus;
    constexpr knhv::u64 restricted_controls[] = {
        0U, knhv::kVmxFeatureControlLock, knhv::kVmxFeatureControlVmxonOutsideSmx,
    };

    for (const auto control : restricted_controls) {
        std::array<knhv::VmxCapabilitySample, 2> vmx_samples = {
            MakeVmxSample(0U, 19U), MakeVmxSample(1U, 19U)};
        for (auto& sample : vmx_samples) sample.feature_control = control;
        auto snapshot = MakeNativeCapability(cpu_samples, vmx_samples);
        Check(state, "native capability requires locked VMX outside SMX",
              knhv::ValidateTargetEvidenceSnapshot(
                  &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U) ==
                  Status::CoverageIncomplete);

        snapshot.verdict = static_cast<std::uint32_t>(knhv::TargetEvidenceVerdict::Blocked);
        knhv::TargetEvidenceSnapshotResult result{};
        Check(state, "blocked firmware evidence remains readable without CapabilityComplete",
              knhv::BuildTargetEvidenceManifestFromSnapshot(
                  &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U, &result) &&
                  result.status == static_cast<std::uint32_t>(Status::Success) &&
                  (result.manifest.flags & knhv::kTargetEvidenceFlagCapabilityComplete) == 0U);
    }
}

void CheckNativeVmxRegionFormat(TestState& state) {
    const std::array<knhv::CpuMatrixSample, 2> cpu_samples = {
        MakeCpuSample(0U), MakeCpuSample(1U)};
    constexpr knhv::u64 revision_and_controls = 1ULL | knhv::kVmxBasicTrueControls;
    constexpr knhv::u64 unsupported_formats[] = {
        6ULL << 50U,
        (4097ULL << 32U) | (6ULL << 50U),
        4096ULL << 32U,
    };
    using Status = knhv::TargetEvidenceSnapshotStatus;

    for (const auto format : unsupported_formats) {
        std::array<knhv::VmxCapabilitySample, 2> vmx_samples = {
            MakeVmxSample(0U, 19U), MakeVmxSample(1U, 19U)};
        for (auto& sample : vmx_samples) sample.vmx_basic = revision_and_controls | format;
        auto snapshot = MakeNativeCapability(cpu_samples, vmx_samples);
        Check(state, "native capability requires a supported VMX region format",
              knhv::ValidateTargetEvidenceSnapshot(
                  &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U) ==
                  Status::CoverageIncomplete);

        snapshot.verdict = static_cast<std::uint32_t>(knhv::TargetEvidenceVerdict::Blocked);
        knhv::TargetEvidenceSnapshotResult result{};
        Check(state, "blocked VMX region evidence remains readable without CapabilityComplete",
              knhv::BuildTargetEvidenceManifestFromSnapshot(
                  &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U, &result) &&
                  result.status == static_cast<std::uint32_t>(Status::Success) &&
                  (result.manifest.flags & knhv::kTargetEvidenceFlagCapabilityComplete) == 0U);
    }
}

void CheckNativeCapabilityVendor(TestState& state) {
    std::array<knhv::CpuMatrixSample, 2> cpu_samples = {
        MakeCpuSample(0U), MakeCpuSample(1U)};
    const std::array<knhv::VmxCapabilitySample, 2> vmx_samples = {
        MakeVmxSample(0U, 19U), MakeVmxSample(1U, 19U)};
    for (auto& sample : cpu_samples) {
        sample.vendor_ebx = 0x68747541U;
        sample.vendor_ecx = 0x444D4163U;
        sample.vendor_edx = 0x69746E65U;
    }
    using Status = knhv::TargetEvidenceSnapshotStatus;
    auto snapshot = MakeNativeCapability(cpu_samples, vmx_samples);
    Check(state, "native Intel capability requires a GenuineIntel processor matrix",
          knhv::ValidateTargetEvidenceSnapshot(
              &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U) ==
              Status::CoverageIncomplete);

    snapshot.profile = static_cast<std::uint32_t>(knhv::TargetEvidenceProfile::WhpManaged);
    snapshot.flags &= ~knhv::kTargetEvidenceSnapshotFlagVmxMatrix;
    snapshot.vmx_matrix = {};
    knhv::TargetEvidenceSnapshotResult result{};
    Check(state, "WHP capability can use a non-Intel CPU matrix without Intel VMX evidence",
          knhv::BuildTargetEvidenceManifestFromSnapshot(
              &snapshot, cpu_samples.data(), 2U, nullptr, 0U, &result) &&
              result.status == static_cast<std::uint32_t>(Status::Success) &&
              (result.manifest.flags & knhv::kTargetEvidenceFlagCapabilityComplete) != 0U);
}

void CheckReleaseAndOwnerPath(TestState& state) {
    const std::array<knhv::CpuMatrixSample, 2> cpu_samples = {
        MakeCpuSample(0U), MakeCpuSample(1U)};
    const std::array<knhv::VmxCapabilitySample, 2> vmx_samples = {
        MakeVmxSample(0U, 19U), MakeVmxSample(1U, 19U)};
    auto snapshot = MakeNativeRelease(cpu_samples, vmx_samples);
    knhv::TargetEvidenceSnapshotResult result{};
    Check(state, "native release snapshot closes every evidence dependency",
          knhv::BuildTargetEvidenceManifestFromSnapshot(
              &snapshot, cpu_samples.data(),
              static_cast<std::uint32_t>(cpu_samples.size()),
              vmx_samples.data(),
              static_cast<std::uint32_t>(vmx_samples.size()), &result) &&
              result.status == static_cast<std::uint32_t>(
                                   knhv::TargetEvidenceSnapshotStatus::Success) &&
              result.writer_status == static_cast<std::uint32_t>(
                                          knhv::TargetEvidenceWriterStatus::
                                              Success) &&
              knhv::IsTargetEvidenceSnapshotResultValid(&result));

    auto missing = snapshot;
    missing.flags &= ~knhv::kTargetEvidenceSnapshotFlagRecoveryReady;
    Check(state, "native release blocks missing recovery evidence",
          knhv::ValidateTargetEvidenceSnapshot(
              &missing, cpu_samples.data(),
              static_cast<std::uint32_t>(cpu_samples.size()), vmx_samples.data(),
              static_cast<std::uint32_t>(vmx_samples.size())) ==
              knhv::TargetEvidenceSnapshotStatus::CoverageIncomplete);

    auto wrong_owner = snapshot;
    wrong_owner.owner_gate.owner = static_cast<std::uint32_t>(
        knhv::HvOwnerKindV2::ExternalL0);
    Check(state, "native release rejects a mismatched owner gate",
          knhv::ValidateTargetEvidenceSnapshot(
              &wrong_owner, cpu_samples.data(),
              static_cast<std::uint32_t>(cpu_samples.size()), vmx_samples.data(),
              static_cast<std::uint32_t>(vmx_samples.size())) ==
              knhv::TargetEvidenceSnapshotStatus::OwnerEvidenceInvalid);

    auto private_root = snapshot;
    private_root.signature.status = static_cast<std::uint32_t>(
        knhv::TargetEvidenceSignatureStatus::PrivateTestRoot);
    private_root.signature.wintrust_status = 1U;
    private_root.signature.result_flags =
        knhv::kTargetEvidenceSignatureResultPrivateRootAccepted;
    knhv::TargetEvidenceSnapshotResult blocked{};
    Check(state, "native release rejects a private test root",
          knhv::BuildTargetEvidenceManifestFromSnapshot(
              &private_root, cpu_samples.data(),
              static_cast<std::uint32_t>(cpu_samples.size()), vmx_samples.data(),
              static_cast<std::uint32_t>(vmx_samples.size()), &blocked) &&
              blocked.status == static_cast<std::uint32_t>(
                                    knhv::TargetEvidenceSnapshotStatus::
                                        WriterRejected) &&
              blocked.writer_status == static_cast<std::uint32_t>(
                                           knhv::TargetEvidenceWriterStatus::
                                               SignatureUntrusted));
}

void CheckOwnerEvidenceAgreement(TestState& state) {
    const std::array<knhv::CpuMatrixSample, 2> cpu_samples = {
        MakeCpuSample(0U), MakeCpuSample(1U)};
    const std::array<knhv::VmxCapabilitySample, 2> vmx_samples = {
        MakeVmxSample(0U, 19U), MakeVmxSample(1U, 19U)};
    using Status = knhv::TargetEvidenceSnapshotStatus;

    const auto native_release = MakeNativeRelease(cpu_samples, vmx_samples);
    auto snapshot = native_release;
    snapshot.owner_observation.boot_handoff =
        static_cast<std::uint32_t>(knhv::OwnerEvidenceState::Clear);
    knhv::TargetEvidenceSnapshotResult result{};
    Check(state, "a gate claiming ownership cannot replace a missing boot handoff",
          !knhv::BuildTargetEvidenceManifestFromSnapshot(
              &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U,
              &result) &&
              result.status == static_cast<std::uint32_t>(Status::OwnerEvidenceInvalid));

    snapshot = native_release;
    snapshot.owner_observation.vbs =
        static_cast<std::uint32_t>(knhv::OwnerEvidenceState::Present);
    Check(state, "native evidence rejects an owner gate that contradicts observed VBS",
          knhv::ValidateTargetEvidenceSnapshot(
              &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U) ==
              Status::OwnerEvidenceInvalid);

    snapshot.verdict =
        static_cast<std::uint32_t>(knhv::TargetEvidenceVerdict::Blocked);
    const bool evaluated = knhv::EvaluateOwnerGate(&snapshot.owner_observation,
                                                    &snapshot.owner_gate);
    Check(state, "matching blocked evidence keeps the recorded ownership conflict",
          evaluated &&
              knhv::BuildTargetEvidenceManifestFromSnapshot(
                  &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U,
                  &result) &&
              result.status == static_cast<std::uint32_t>(Status::Success) &&
              (result.manifest.flags & knhv::kTargetEvidenceFlagOwnerVerified) == 0U);

    snapshot.owner_gate.reason =
        static_cast<std::uint32_t>(knhv::OwnerGateReason::HvciActive);
    Check(state, "blocked evidence must describe the same ownership conflict",
          knhv::ValidateTargetEvidenceSnapshot(
              &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U) ==
              Status::OwnerEvidenceInvalid);

    snapshot = native_release;
    ++snapshot.owner_gate.generation;
    Check(state, "stale owner gate still reports a generation mismatch",
          knhv::ValidateTargetEvidenceSnapshot(
              &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U) ==
              Status::GenerationMismatch);
}

void CheckNativeOwnerAgainstCpuSamples(TestState& state) {
    const std::array<knhv::VmxCapabilitySample, 2> vmx_samples = {
        MakeVmxSample(0U, 19U), MakeVmxSample(1U, 19U)};
    std::array<knhv::CpuMatrixSample, 2> cpu_samples = {
        MakeCpuSample(0U), MakeCpuSample(1U)};
    using Status = knhv::TargetEvidenceSnapshotStatus;
    knhv::TargetEvidenceSnapshotResult result{};
    const auto build = [&](const knhv::TargetEvidenceSnapshot& snapshot) {
        return knhv::BuildTargetEvidenceManifestFromSnapshot(
            &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U, &result);
    };
    const auto owner_verified = [&] {
        return (result.manifest.flags & knhv::kTargetEvidenceFlagOwnerVerified) != 0U;
    };

    for (auto& sample : cpu_samples) {
        sample.feature_flags |= knhv::kCpuMatrixFeatureHypervisor;
    }
    auto snapshot = MakeNativeRelease(cpu_samples, vmx_samples);
    Check(state, "native ownership cannot pass with hypervisor-present CPU features",
          !build(snapshot) &&
              result.status == static_cast<std::uint32_t>(Status::OwnerEvidenceInvalid));

    for (auto& sample : cpu_samples) {
        sample.feature_flags &= ~knhv::kCpuMatrixFeatureHypervisor;
        sample.leaf1_ecx |= 1U << 31;
    }
    snapshot = MakeNativeRelease(cpu_samples, vmx_samples);
    Check(state, "a true CPUID presence bit cannot be lost in the CPU summary",
          !build(snapshot) &&
              result.status == static_cast<std::uint32_t>(Status::OwnerEvidenceInvalid));
    snapshot.stage = static_cast<std::uint32_t>(knhv::TargetEvidenceStage::Capability);
    Check(state, "capability evidence retains a conflicting owner without verifying it",
          build(snapshot) && result.status == static_cast<std::uint32_t>(Status::Success) &&
              !owner_verified());

    cpu_samples[0].leaf1_ecx &= ~(1U << 31U);
    snapshot = MakeNativeRelease(cpu_samples, vmx_samples);
    snapshot.verdict = static_cast<std::uint32_t>(knhv::TargetEvidenceVerdict::Blocked);
    Check(state, "one collected processor can invalidate the native owner flag in a blocked record",
          build(snapshot) && result.status == static_cast<std::uint32_t>(Status::Success) &&
              !owner_verified());

    cpu_samples[1].status = knhv::kCpuMatrixSampleMigrated;
    snapshot = MakeNativeRelease(cpu_samples, vmx_samples);
    snapshot.verdict = static_cast<std::uint32_t>(knhv::TargetEvidenceVerdict::Blocked);
    snapshot.flags &= ~knhv::kTargetEvidenceSnapshotFlagDeviceProfiles;
    Check(state, "an uncollected CPUID sample cannot contradict the owner observation",
          build(snapshot) && result.status == static_cast<std::uint32_t>(Status::Success) &&
              owner_verified());
}

void CheckWhpOwnerAgainstCpuSamples(TestState& state) {
    std::array<knhv::CpuMatrixSample, 2> cpu_samples = {
        MakeCpuSample(0U), MakeCpuSample(1U)};
    const std::array<knhv::VmxCapabilitySample, 2> vmx_samples = {
        MakeVmxSample(0U, 19U), MakeVmxSample(1U, 19U)};
    for (auto& sample : cpu_samples) {
        sample.leaf1_ecx |= 1U << 31;
        sample.feature_flags |= knhv::kCpuMatrixFeatureHypervisor;
    }
    auto snapshot = MakeNativeCapability(cpu_samples, vmx_samples);
    snapshot.profile = static_cast<std::uint32_t>(knhv::TargetEvidenceProfile::WhpManaged);
    snapshot.flags |= knhv::kTargetEvidenceSnapshotFlagOwnerObservation |
                      knhv::kTargetEvidenceSnapshotFlagOwnerGate;
    snapshot.owner_observation = MakeOwnerObservation(
        knhv::HvOwnerKindV2::WhpManaged, knhv::HvProviderStateV2::Active,
        snapshot.generation);
    snapshot.owner_observation.cpuid_hypervisor =
        static_cast<std::uint32_t>(knhv::OwnerEvidenceState::Present);
    knhv::EvaluateOwnerGate(&snapshot.owner_observation, &snapshot.owner_gate);
    knhv::TargetEvidenceSnapshotResult result{};
    Check(state, "WHP evidence permits a disclosed hypervisor",
          knhv::BuildTargetEvidenceManifestFromSnapshot(
              &snapshot, cpu_samples.data(), 2U, vmx_samples.data(), 2U, &result) &&
              result.status == static_cast<std::uint32_t>(
                                   knhv::TargetEvidenceSnapshotStatus::Success) &&
              (result.manifest.flags & knhv::kTargetEvidenceFlagOwnerVerified) != 0U);
}

void CheckMalformedSnapshot(TestState& state) {
    auto snapshot = MakeSyntheticRelease();
    auto bad_flags = snapshot;
    bad_flags.flags |= 1U << 31;
    Check(state, "snapshot rejects unknown flags",
          knhv::ValidateTargetEvidenceSnapshot(&bad_flags, nullptr, 0U,
                                               nullptr, 0U) ==
              knhv::TargetEvidenceSnapshotStatus::InvalidArgument);

    auto bad_timestamp = snapshot;
    bad_timestamp.started_tsc = 300U;
    bad_timestamp.ended_tsc = 200U;
    Check(state, "snapshot rejects a backwards timestamp",
          knhv::ValidateTargetEvidenceSnapshot(&bad_timestamp, nullptr, 0U,
                                               nullptr, 0U) ==
              knhv::TargetEvidenceSnapshotStatus::TimestampInvalid);

    auto bad_artifact = snapshot;
    FillDigest(bad_artifact.artifact_hash, 0U);
    Check(state, "snapshot rejects an artifact flag without a hash",
          knhv::ValidateTargetEvidenceSnapshot(&bad_artifact, nullptr, 0U,
                                               nullptr, 0U) ==
              knhv::TargetEvidenceSnapshotStatus::ArtifactEvidenceMissing);

    knhv::TargetEvidenceSnapshotResult forged{};
    forged.size = sizeof(forged);
    forged.version = knhv::kTargetEvidenceSnapshotContractVersion;
    forged.status = static_cast<std::uint32_t>(
        knhv::TargetEvidenceSnapshotStatus::Success);
    forged.writer_status = static_cast<std::uint32_t>(
        knhv::TargetEvidenceWriterStatus::Success);
    Check(state, "snapshot result rejects a forged success",
          !knhv::IsTargetEvidenceSnapshotResultValid(&forged));

    forged.status = static_cast<std::uint32_t>(
        knhv::TargetEvidenceSnapshotStatus::WriterRejected);
    forged.reason = static_cast<std::uint32_t>(
        knhv::TargetEvidenceReason::SignatureUnverified);
    forged.writer_status = static_cast<std::uint32_t>(
        knhv::TargetEvidenceWriterStatus::SignatureUntrusted);
    forged.manifest.version = knhv::kTargetEvidenceContractVersion;
    Check(state, "snapshot result rejects a partial manifest",
          !knhv::IsTargetEvidenceSnapshotResultValid(&forged));
}

void CheckInventoryPath(TestState& state) {
    auto inventory = MakeSnapshot(knhv::TargetEvidenceProfile::SyntheticLab,
                                  knhv::TargetEvidenceStage::Inventory,
                                  knhv::TargetEvidenceVerdict::Ready);
    inventory.generation = 0U;
    knhv::TargetEvidenceSnapshotResult result{};
    Check(state, "inventory snapshot remains unsigned and hardware-free",
          knhv::BuildTargetEvidenceManifestFromSnapshot(
              &inventory, nullptr, 0U, nullptr, 0U, &result) &&
              result.status == static_cast<std::uint32_t>(
                                   knhv::TargetEvidenceSnapshotStatus::Success) &&
              result.manifest.generation == 0U);
}

}  // namespace

void RunTargetEvidenceSnapshotContract(TestState& state) {
    CheckAbiAndText(state);
    CheckSyntheticPath(state);
    CheckSyntheticFixtureRoundTrip(state);
    CheckSyntheticFixtureRejection(state);
    CheckMatrixPath(state);
    CheckCrossMatrixCoverage(state);
    CheckNativeFirmwareCapability(state);
    CheckNativeVmxRegionFormat(state);
    CheckNativeCapabilityVendor(state);
    CheckReleaseAndOwnerPath(state);
    CheckOwnerEvidenceAgreement(state);
    CheckNativeOwnerAgainstCpuSamples(state);
    CheckWhpOwnerAgainstCpuSamples(state);
    CheckMalformedSnapshot(state);
    CheckInventoryPath(state);
}

}  // namespace knhv_tests
