#include "test_support.h"
#include "knhv_native_nested_runtime.h"
#include "knhv_native_vmx_profile.h"

#include <array>
#include <cstring>

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kGeneration = 19;
constexpr u64 kHiddenEpt = kVmxEptVpidCapEptFiveLevel |
    kVmxEptVpidCapSupervisorShadowStack | kVmxEptVpidCapHlatPrefixMask;

u64& Msr(NativeVmxMsrBank& bank, u32 msr) {
    return bank.values[msr - kNativeVmxMsrFirst];
}

void SyncControls(NativeVmxMsrBank& bank) {
    auto& caps = bank.capabilities;
    const VmxControlCapability* controls[] = {&caps.pin_controls, &caps.primary_controls,
        &caps.exit_controls, &caps.entry_controls};
    constexpr u32 defaults[] = {0x16U, 0x0401E172U, 0x36DFFU, 0x11FFU};
    for (u32 index = 0; index < 4; ++index) {
        const auto& control = *controls[index];
        const u64 pair = control.mandatory_one | (control.allowed_one << 32);
        Msr(bank, 0x481 + index) = pair | defaults[index];
        Msr(bank, 0x48D + index) = pair;
    }
    Msr(bank, 0x48B) = caps.secondary_controls.mandatory_one | (caps.secondary_controls.allowed_one << 32);
    Msr(bank, 0x48C) = caps.ept_vpid_cap;
}

NativeVmxMsrBank RawBank(u32 cpu) {
    auto bank = BuildTestNativeVmxMsrBank();
    auto& caps = bank.capabilities;
    caps.logical_index = caps.processor_number = cpu;
    caps.pin_controls.allowed_one = caps.primary_controls.allowed_one = 0xFFFFFFFFULL;
    caps.secondary_controls.allowed_one = caps.entry_controls.allowed_one = caps.exit_controls.allowed_one = 0xFFFFFFFFULL;
    caps.ept_vpid_cap = kVmxEptVpidCapKnownMask;
    Msr(bank, 0x485) = (1ULL << 5) | (4ULL << 16) | (7ULL << 25) | (1ULL << 30);
    SyncControls(bank);
    return bank;
}

struct Fixture {
    std::array<NativeVmxMsrBank, 2> raw{RawBank(0), RawBank(1)}, banks{};
    std::array<VmxCapabilitySample, 2> samples{};
    VmxCapabilityMatrix observed{};
    bool Prepare() {
        const VmxCapabilitySample physical[] = {raw[0].capabilities, raw[1].capabilities};
        bool ready = BuildVmxCapabilityMatrix(physical, 2, 2, &observed);
        for (u32 cpu = 0; cpu < 2; ++cpu) {
            ready &= BuildNativeNestedVmxProfile(raw[cpu], kGeneration, cpu, banks[cpu]);
            samples[cpu] = banks[cpu].capabilities;
        }
        return ready;
    }
    bool Build(NestedRuntimeProfile& profile) const {
        return BuildNativeNestedProjectedRuntimeProfile(observed, samples.data(), 2, profile);
    }
};

bool Executable(const NestedRuntimeProfile& profile) {
    return IsNestedRuntimeProfileValid(&profile) &&
        profile.state == static_cast<u32>(NestedRuntimeState::ExecutableCandidate) &&
        profile.reason == static_cast<u32>(NestedRuntimeReason::None);
}

void Failure(TestState& state, const char* name, const VmxCapabilityMatrix& observed,
             const VmxCapabilitySample* samples, u32 count) {
    NestedRuntimeProfile profile{};
    profile.state = static_cast<u32>(NestedRuntimeState::ExecutableCandidate);
    profile.generation = kGeneration;
    profile.observed_features = ~u64{0};
    const NestedRuntimeProfile empty{};
    Check(state, name, !BuildNativeNestedProjectedRuntimeProfile(observed, samples, count, profile) &&
        std::memcmp(&profile, &empty, sizeof(profile)) == 0);
}

void CheckProjectedPublication(TestState& state) {
    Fixture fixture;
    fixture.raw[1].capabilities.ept_vpid_cap &= ~kVmxEptVpidCapEptFiveLevel;
    SyncControls(fixture.raw[1]);
    const bool prepared = fixture.Prepare();
    Check(state, "hidden physical EPT differences produce equal real projected banks",
        prepared && fixture.observed.state == static_cast<u32>(VmxCapabilityMatrixState::CompleteMixed) &&
        AreNativeNestedProfilesEqual(fixture.banks[0], fixture.banks[1]));
    const auto prior_matrix = fixture.observed;
    const auto prior_samples = fixture.samples;
    NestedRuntimeProfile profile{};
    Check(state, "a complete mixed physical observation can publish the verified uniform projected profile",
        prepared && fixture.Build(profile) && Executable(profile) && profile.expected_processors == 2 &&
        profile.valid_processors == 2 && profile.generation == kGeneration &&
        (profile.observed_ept_vpid_caps & kHiddenEpt) == 0);
    Check(state, "projected profile publication leaves the raw observation and every input sample unchanged",
        std::memcmp(&fixture.observed, &prior_matrix, sizeof(prior_matrix)) == 0 &&
        std::memcmp(fixture.samples.data(), prior_samples.data(), sizeof(prior_samples)) == 0);
    Fixture uniform;
    const bool uniform_ready = uniform.Prepare();
    Check(state, "uniform physical tertiary and EPT metadata are filtered from the published runtime summary",
        uniform_ready && (uniform.observed.feature_intersection & kVmxFeatureTertiaryControls) != 0 &&
        (uniform.observed.ept_vpid_intersection & kHiddenEpt) == kHiddenEpt &&
        uniform.Build(profile) && Executable(profile) &&
        (profile.observed_features & kVmxFeatureTertiaryControls) == 0 &&
        (profile.observed_ept_vpid_caps & kHiddenEpt) == 0);
}

void CheckBlockedProfiles(TestState& state) {
    Fixture fixture;
    fixture.raw[0].capabilities.secondary_controls.allowed_one &= ~static_cast<u64>(kVmxSecondaryEnableVpid);
    fixture.raw[1].capabilities.secondary_controls.allowed_one &= ~static_cast<u64>(kVmxSecondaryEnableVpid);
    SyncControls(fixture.raw[0]); SyncControls(fixture.raw[1]);
    NestedRuntimeProfile profile{};
    const bool ready = fixture.Prepare();
    Check(state, "equal projected banks missing required VPID retain the classifier blocked result",
        ready && AreNativeNestedProfilesEqual(fixture.banks[0], fixture.banks[1]) &&
        fixture.Build(profile) && IsNestedRuntimeProfileValid(&profile) &&
        profile.state == static_cast<u32>(NestedRuntimeState::Blocked) &&
        profile.reason == static_cast<u32>(NestedRuntimeReason::RequiredFeatureMissing));
    Fixture mixed;
    const bool mixed_ready = mixed.Prepare();
    mixed.samples[1].secondary_controls.allowed_one &= ~static_cast<u64>(kVmxSecondaryEnableTscScaling);
    Check(state, "mixed projected samples remain blocked rather than being reduced to an invented common profile",
        mixed_ready && mixed.Build(profile) && IsNestedRuntimeProfileValid(&profile) &&
        profile.state == static_cast<u32>(NestedRuntimeState::Blocked) &&
        profile.reason == static_cast<u32>(NestedRuntimeReason::MatrixMixed));
    mixed.samples[1] = {};
    mixed.samples[1].size = sizeof(VmxCapabilitySample);
    mixed.samples[1].version = kVmxCapabilityContractVersion;
    mixed.samples[1].logical_index = mixed.samples[1].processor_number = 1;
    mixed.samples[1].status = kVmxCapabilitySampleMsrReadFailed;
    Check(state, "a valid failed projected sample retains the classifier incomplete result",
        mixed_ready && mixed.Build(profile) && IsNestedRuntimeProfileValid(&profile) &&
        profile.state == static_cast<u32>(NestedRuntimeState::Blocked) &&
        profile.reason == static_cast<u32>(NestedRuntimeReason::MatrixIncomplete));
    Fixture misc;
    Msr(misc.raw[1], 0x485) ^= 1ULL << 30;
    const bool misc_ready = misc.Prepare();
    Check(state, "a feature matrix cannot replace the full bank equality gate for MISC differences",
        misc_ready && misc.Build(profile) && Executable(profile) &&
        !AreNativeNestedProfilesEqual(misc.banks[0], misc.banks[1]));
}

void CheckRejectedInputs(TestState& state) {
    Fixture fixture;
    Check(state, "projected profile rejection cases use successfully projected physical capability fixtures",
        fixture.Prepare());
    Failure(state, "a null projected array clears a stale executable profile", fixture.observed, nullptr, 2);
    for (const u32 count : {0U, 1U, 3U, kVmxCapabilityMaxProcessors + 1})
        Failure(state, "projected counts must match the complete observed CPU count",
            fixture.observed, fixture.samples.data(), count);
    for (u32 fault = 0; fault < 5; ++fault) {
        auto observed = fixture.observed;
        if (fault == 0) observed.reserved[0] = 1;
        if (fault == 1) observed.generation = 0;
        if (fault == 2) ++observed.generation;
        if (fault == 3) observed.flags ^= kVmxMatrixSamplesComplete;
        if (fault == 4) observed.state = static_cast<u32>(VmxCapabilityMatrixState::Invalid);
        Failure(state, "invalid or stale raw matrices cannot authorize a projected profile",
            observed, fixture.samples.data(), 2);
    }
    VmxCapabilityMatrix incomplete{}, empty{};
    BuildVmxCapabilityMatrix(fixture.samples.data(), 1, 2, &incomplete);
    BuildVmxCapabilityMatrix(nullptr, 0, 0, &empty);
    Failure(state, "a partial raw observation cannot authorize projected publication", incomplete, fixture.samples.data(), 2);
    Failure(state, "an empty raw observation cannot authorize projected publication", empty, fixture.samples.data(), 0);
    for (u32 fault = 0; fault < 6; ++fault) {
        auto samples = fixture.samples;
        if (fault == 0) samples[1].reserved0 = 1;
        if (fault == 1) samples[1].logical_index = samples[0].logical_index;
        if (fault == 2) samples[1].processor_number = samples[0].processor_number;
        if (fault == 3) ++samples[1].generation;
        if (fault == 4) { ++samples[0].generation; ++samples[1].generation; }
        if (fault == 5) samples[1].status = 0;
        Failure(state, "invalid duplicate or stale projected samples clear a prior executable summary",
            fixture.observed, samples.data(), 2);
    }
}

void CheckPhysicalBounds(TestState& state) {
    Fixture features;
    for (auto& raw : features.raw) {
        raw.capabilities.secondary_controls.allowed_one &= ~static_cast<u64>(kVmxSecondaryEnableTscScaling);
        SyncControls(raw);
    }
    Check(state, "physical feature bounds use a real projection without TSC scaling",
        features.Prepare() && (features.observed.feature_intersection & kVmxFeatureTscScaling) == 0);
    Fixture ept;
    for (auto& raw : ept.raw) {
        raw.capabilities.ept_vpid_cap &= ~kVmxEptVpidCapEptOneGigabyte;
        SyncControls(raw);
    }
    Check(state, "physical EPT bounds use real projected banks without one gigabyte pages",
        ept.Prepare() && (ept.observed.ept_vpid_intersection & kVmxEptVpidCapEptOneGigabyte) == 0);
    for (u32 count = 1; count <= 2; ++count) {
        auto fake_features = features.samples;
        auto fake_ept = ept.samples;
        for (u32 cpu = 0; cpu < count; ++cpu) {
            fake_features[cpu].secondary_controls.allowed_one |= kVmxSecondaryEnableTscScaling;
            fake_ept[cpu].ept_vpid_cap |= kVmxEptVpidCapEptOneGigabyte;
        }
        Failure(state, "projected feature union cannot exceed the physical common feature contract",
            features.observed, fake_features.data(), 2);
        Failure(state, "projected EPT union cannot exceed the physical common EPT contract",
            ept.observed, fake_ept.data(), 2);
    }
}
}  // namespace

void RunNativePublishedProfileContract(TestState& state) {
    CheckProjectedPublication(state);
    CheckBlockedProfiles(state);
    CheckRejectedInputs(state);
    CheckPhysicalBounds(state);
}
}  // namespace knhv_tests
