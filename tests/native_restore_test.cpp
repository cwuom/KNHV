#include "test_support.h"
#include "knhv_native_restore.h"

namespace knhv_tests {
namespace {

void CheckNativeStopCompletion(TestState& state) {
    using knhv::NativeStopCompletion;
    constexpr NativeStopCompletion completed{true, true, true, true, true};
    Check(state, "native stop confirms completion after all release conditions hold",
          knhv::IsNativeStopCompletionConfirmed(completed));
    struct UnconfirmedStop {
        const char* name;
        bool NativeStopCompletion::*condition;
    };
    const UnconfirmedStop cases[] = {
        {"native stop requires a stopped processor", &NativeStopCompletion::ProcessorStopped},
        {"native stop requires the completed stage", &NativeStopCompletion::StageStopped},
        {"native stop requires a quiescent handoff", &NativeStopCompletion::Quiesced},
        {"native stop requires the request to be consumed", &NativeStopCompletion::RequestConsumed},
        {"native stop requires cleared VMCS ownership", &NativeStopCompletion::VmcsCleared},
    };
    for (const auto& test : cases) {
        auto incomplete = completed;
        incomplete.*(test.condition) = false;
        Check(state, test.name, !knhv::IsNativeStopCompletionConfirmed(incomplete));
    }
}

void CheckNativeLaunchRelease(TestState& state) {
    using knhv::IsNativeLaunchReleaseConfirmed;
    Check(state, "a never-started CPU with no VMX ownership is available",
          IsNativeLaunchReleaseConfirmed({true, false, true, true}));
    Check(state, "a completed launch rollback with no VMX ownership is available",
          IsNativeLaunchReleaseConfirmed({false, true, true, true}));
    Check(state, "an unproven launch state cannot be a native coordinator",
          !IsNativeLaunchReleaseConfirmed({false, false, true, true}));
    Check(state, "conflicting launch release states are rejected",
          !IsNativeLaunchReleaseConfirmed({true, true, true, true}));
    Check(state, "launch rollback with an active teardown request remains unresolved",
          !IsNativeLaunchReleaseConfirmed({false, true, false, true}));
    Check(state, "launch rollback with an uncleared VMCS remains unresolved",
          !IsNativeLaunchReleaseConfirmed({false, true, true, false}));
}

void CheckLaunchDpcTimeout(TestState& state) {
    using knhv::LaunchDpcTimeoutDisposition;
    int rechecks = 0;
    const auto cancelled = knhv::ResolveLaunchDpcTimeout(
        [] { return true; }, [&] { ++rechecks; return false; });
    Check(state, "a queued launch DPC can be cancelled without a second wait",
          cancelled == LaunchDpcTimeoutDisposition::Cancelled && rechecks == 0);

    bool published = false;
    const auto completed = knhv::ResolveLaunchDpcTimeout(
        [&] { published = true; return false; },
        [&] { ++rechecks; return published; });
    Check(state, "a launch DPC completed during cancellation is ready to drain",
          completed == LaunchDpcTimeoutDisposition::Completed && rechecks == 1);

    const auto unresolved = knhv::ResolveLaunchDpcTimeout(
        [] { return false; }, [&] { ++rechecks; return false; });
    Check(state, "a launch DPC without observed completion remains unresolved",
          unresolved == LaunchDpcTimeoutDisposition::Unresolved && rechecks == 2);
}

}  // namespace

void RunNativeRestoreContract(TestState& state) {
    CheckNativeStopCompletion(state);
    CheckNativeLaunchRelease(state);
    CheckLaunchDpcTimeout(state);
    constexpr std::uint64_t data = 0x00CFF3000000FFFFULL;
    const knhv::NativeDataSegmentCache baseline{0x2B, 0, 0xFFFFFFFF, 0xC0F3};
    const auto valid = [](const knhv::NativeDataSegmentCache& cache,
                          std::uint64_t descriptor = 0x00CFF3000000FFFFULL,
                          std::uint64_t limit = 0x2F, bool msrBase = false,
                          unsigned bits = 48) {
        return knhv::IsNativeDataSegmentRestorable(
            cache, descriptor, limit, msrBase, bits);
    };
    Check(state, "native restore accepts an exact RPL3 data descriptor cache",
          valid(baseline));
    auto changed = baseline;
    changed.Selector = 0x28;
    Check(state, "native restore supports a data selector at kernel RPL",
          valid(changed));
    changed = baseline;
    changed.Base = 0x12345000;
    Check(state, "native restore decodes every GDT base fragment",
          valid(changed, 0x12CFF3345000FFFFULL));
    changed.Base = 0xFFFFF80012345678ULL;
    Check(state, "native restore preserves FS GS MSR bases independently of GDT",
          valid(changed, data, 0x2F, true));
    changed.Base = 0x0000800000000000ULL;
    Check(state, "native restore rejects a noncanonical FS GS MSR base",
          !valid(changed, data, 0x2F, true));
    changed.Base = 0x00F0000000001000ULL;
    Check(state, "native restore uses the actual linear address width",
          !valid(changed, data, 0x2F, true, 48) &&
              valid(changed, data, 0x2F, true, 57));
    Check(state, "native restore rejects unknown address widths",
          !valid(baseline, data, 0x2F, false, 0) &&
              !valid(baseline, data, 0x2F, false, 64));

    for (unsigned selector = 0; selector < 4; ++selector) {
        const knhv::NativeDataSegmentCache nullCache{selector, 0, 0, 0x10000};
        Check(state, "native null selectors do not read a GDT entry",
              valid(nullCache, ~0ULL, 0));
    }
    for (unsigned selector = 4; selector < 8; ++selector) {
        const knhv::NativeDataSegmentCache ldt{selector, 0, 0, 0x10000};
        Check(state, "native restore rejects LDT index zero selectors",
              !valid(ldt));
    }
    changed = {0, 0xFFFFF80012345678ULL, 0, 0x10000};
    Check(state, "native null FS GS selectors retain their MSR base",
          valid(changed, 0, 0, true));
    changed = {0, ~0ULL, 0xFFFFFFFF, 0x1C093};
    Check(state, "native restore permits unspecified unusable DS ES cache values",
          valid(changed, 0, 0, false));
    changed.Base = 0xFFFFF80012345678ULL;
    Check(state, "native restore permits unspecified unusable FS GS limits",
          valid(changed, 0, 0, true));
    changed.Base = 0x0000800000000000ULL;
    Check(state, "native unusable FS GS still require canonical bases",
          !valid(changed, 0, 0, true));
    changed = {0, 0, 0, 0x10100};
    Check(state, "native restore rejects reserved null access-right bits",
          !valid(changed));
    changed = {0, 0, 0, 0};
    Check(state, "native restore rejects a null selector marked usable",
          !valid(changed));

    struct InvalidSample {
        knhv::NativeDataSegmentCache cache;
        std::uint64_t descriptor;
        std::uint64_t gdtLimit;
    };
    const InvalidSample invalid[] = {
        {{0x1002B, 0, 0xFFFFFFFF, 0xC0F3}, data, 0x2F},
        {{0x2F, 0, 0xFFFFFFFF, 0xC0F3}, data, 0x2F},
        {baseline, data, 0x2E},
        {baseline, data, 0x10000},
        {baseline, data & ~(1ULL << 47), 0x2F},
        {baseline, data & ~(1ULL << 44), 0x2F},
        {baseline, data & ~(1ULL << 40), 0x2F},
        {baseline, data & ~(3ULL << 45), 0x2F},
        {{0x2B, 1, 0xFFFFFFFF, 0xC0F3}, data, 0x2F},
        {{0x2B, 0, 0xFFFFFFFE, 0xC0F3}, data, 0x2F},
        {{0x2B, 0, 0xFFFFFFFF, 0xC0F2}, data, 0x2F},
        {{0x2B, 0, 0xFFFFFFFF, 0x1C0F3}, data, 0x2F},
        {{0x2B, 0, 0x100000000ULL, 0xC0F3}, data, 0x2F},
        {{0x2B, 0, 0xFFFFFFFF, 0x10000C0F3ULL}, data, 0x2F},
        {{0x2B, 0, 0xFFFFFFFF, 0xE0F3}, data | (1ULL << 53), 0x2F},
        {{0x2B, 0, 0xFFFFFFFF, 0xC0F9}, 0x00CFF9000000FFFFULL, 0x2F},
        {{0x2B, 0, 0xFFFFFFFF, 0xE0FB}, 0x00EFFB000000FFFFULL, 0x2F},
    };
    for (const auto& sample : invalid) {
        Check(state, "native restore rejects an irreproducible descriptor cache",
              !valid(sample.cache, sample.descriptor, sample.gdtLimit));
    }
    changed = {0x2B, 0, 0xFFFFFFFF, 0xC0FB};
    Check(state, "native restore accepts readable nonconforming code as data",
          valid(changed, 0x00CFFB000000FFFFULL));
    changed.AccessRights = 0xC09F;
    Check(state, "native restore accepts readable conforming code with RPL3",
          valid(changed, 0x00CF9F000000FFFFULL));
    changed = {0x2B, 0, 0x1234, 0x40F3};
    Check(state, "native restore distinguishes byte and page segment granularity",
          valid(changed, 0x0040F30000001234ULL));
}

}  // namespace knhv_tests
