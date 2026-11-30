#include "test_support.h"
#include "knhv_native_restore.h"

#include <array>
#include <cstddef>

namespace knhv_tests {
namespace {

struct CetMsrSnapshot {
    std::uint64_t supervisor_cet;
    std::uint64_t pl0_ssp;
    std::uint64_t interrupt_ssp_table;
    std::uint32_t writes = 0;
    std::uint32_t unknown_msr = 0;
    std::array<std::uint32_t, 3> written_msrs{};
    std::uint32_t overflow = 0;
};
static_assert(sizeof(CetMsrSnapshot) == 0x30);
static_assert(offsetof(CetMsrSnapshot, writes) == 0x18);
static_assert(offsetof(CetMsrSnapshot, unknown_msr) == 0x1C);
static_assert(offsetof(CetMsrSnapshot, written_msrs) == 0x20);
static_assert(offsetof(CetMsrSnapshot, overflow) == 0x2C);

extern "C" void HvTestNativeCetHandoff(const std::uint64_t* frame,
                                      CetMsrSnapshot* snapshot,
                                      std::uint32_t enabled);

void CheckNativeCetHandoff(TestState& state) {
    constexpr std::size_t supervisor_cet_slot = 0x1118 / sizeof(std::uint64_t);
    constexpr std::size_t live_ssp_slot = 0x1120 / sizeof(std::uint64_t);
    constexpr std::size_t interrupt_table_slot = 0x1128 / sizeof(std::uint64_t);
    alignas(64) std::array<std::uint64_t, 0x1180 / sizeof(std::uint64_t)> frame{};
    frame.fill(0xA5B6C7D8E9FA1020ULL);
    frame[supervisor_cet_slot] = 5;
    frame[interrupt_table_slot] = 0xFFFFF80313579000ULL;
    struct Case { const char* name; std::uint64_t pl0; std::uint64_t live; };
    constexpr Case cases[] = {
        {"zero PL0 and distinct live SSP", 0, 0xFFFFF80011223340ULL},
        {"nonzero PL0 and distinct live SSP", 0xFFFFF801A1B2C300ULL, 0xFFFFF802D4E5F600ULL},
        {"zero PL0 and zero live SSP", 0, 0},
        {"equal nonzero PL0 and live SSP", 0xFFFFF8042468A000ULL, 0xFFFFF8042468A000ULL},
    };
    for (const auto& test : cases) {
        frame[live_ssp_slot] = test.live;
        const auto before = frame;
        CetMsrSnapshot snapshot{0x11, test.pl0, 0x22};
        HvTestNativeCetHandoff(frame.data(), &snapshot, 1);
        Check(state, "the shared native CET handoff preserves the current PL0_SSP",
              snapshot.pl0_ssp == test.pl0, test.name);
        Check(state, "the shared native CET handoff restores the VMCS-managed CET MSRs",
              snapshot.supervisor_cet == frame[supervisor_cet_slot] &&
                  snapshot.interrupt_ssp_table == frame[interrupt_table_slot], test.name);
        Check(state, "the shared native CET handoff writes only S_CET and the interrupt SSP table",
              snapshot.writes == 2 && snapshot.unknown_msr == 0 && snapshot.overflow == 0 &&
                  snapshot.written_msrs[0] == 0x6A2 && snapshot.written_msrs[1] == 0x6A8,
              test.name);
        Check(state, "the shared native CET handoff leaves its source context unchanged",
              frame == before, test.name);
    }
    const auto before = frame;
    CetMsrSnapshot disabled{0x1122334455667788ULL, 0xFFFFF805ABCDF000ULL, 0xFFEEDDCCBBAA0099ULL};
    HvTestNativeCetHandoff(frame.data(), &disabled, 0);
    Check(state, "disabled CET handoff leaves every MSR and the source context untouched",
          disabled.supervisor_cet == 0x1122334455667788ULL &&
              disabled.pl0_ssp == 0xFFFFF805ABCDF000ULL &&
              disabled.interrupt_ssp_table == 0xFFEEDDCCBBAA0099ULL && disabled.writes == 0 &&
              disabled.unknown_msr == 0 && disabled.overflow == 0 && frame == before);
}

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

void CheckNativeStopReturn(TestState& state) {
    using Disposition = knhv::NativeStopReturnDisposition;
    struct Case { const char* name; knhv::NativeStopReturn source; Disposition expected; };
    constexpr Case cases[] = {
        {"a deferred owner remains retryable with the original Windows VMXE zero view", {1, true, false, false, true}, Disposition::Deferred},
        {"a deferred owner remains retryable with a guest VMXE one view", {1, true, false, true, true}, Disposition::Deferred},
        {"cleared VMCS and visible VMXE zero cannot prove successful VMXOFF", {0, false, true, false, true}, Disposition::Unresolved},
        {"a consumed request with active VMCS is unresolved even if visible VMXE is zero", {0, true, false, false, true}, Disposition::Unresolved},
        {"a cleared VMCS cannot compensate for an unconsumed request", {1, false, true, false, true}, Disposition::Unresolved},
        {"a native candidate with physical VMXE still set is unresolved", {0, false, true, true, true}, Disposition::Unresolved},
        {"a deferred result from another stop owner cannot roll lifecycle back", {1, true, false, false, false}, Disposition::Unresolved},
        {"a native result from another stop owner cannot publish quiescence", {0, false, true, false, false}, Disposition::Unresolved},
        {"conflicting VMCS ownership flags cannot confirm either return path", {0, true, true, false, true}, Disposition::Unresolved},
        {"a clearing or unknown VMCS state cannot confirm native return", {0, false, false, false, true}, Disposition::Unresolved},
        {"an invalid authorization value is retained as unresolved", {2, true, false, false, true}, Disposition::Unresolved},
        {"an empty return record cannot confirm stopped execution", {}, Disposition::Unresolved},
    };
    for (const auto& test : cases) Check(state, test.name, knhv::ClassifyNativeStopReturn(test.source) == test.expected);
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

void CheckTargetWorkTimeout(TestState& state) {
    using knhv::TargetWorkTimeout;
    using Outcome = knhv::TargetWorkTimeoutDisposition;
    struct Case {
        const char* name;
        TargetWorkTimeout timeout;
        bool joins;
        bool provesStop;
        Outcome outcome;
        unsigned waits;
        unsigned confirmations;
    };
    constexpr TargetWorkTimeout executingStop{false, false, true};
    const Case cases[] = {
        {"executing stop is confirmed when it joins with native proof", executingStop,
         true, true, Outcome::StopConfirmed, 1, 1},
        {"an exited stop worker without native proof is drained but timed out", executingStop,
         true, false, Outcome::Drained, 1, 1},
        {"an executing stop that does not join stays unresolved", executingStop,
         false, true, Outcome::Unresolved, 1, 0},
        {"an executing non-stop task does not extend the deadline", {false, false, false},
         true, true, Outcome::Unresolved, 0, 0},
        {"a terminal stop worker must still join for confirmation", {false, true, false},
         true, true, Outcome::StopConfirmed, 1, 1},
        {"a terminal worker that has not exited stays unresolved", {false, true, false},
         false, true, Outcome::Unresolved, 1, 0},
        {"a cancelled worker drains without confirming a hardware stop", {true, true, false},
         true, true, Outcome::Drained, 1, 0},
    };
    for (const auto& test : cases) {
        unsigned waits = 0;
        unsigned confirmations = 0;
        const auto outcome = knhv::ResolveTargetWorkTimeout(test.timeout,
            [&] { ++waits; return test.joins; },
            [&] { ++confirmations; return waits == 1 && test.joins && test.provesStop; });
        Check(state, test.name, outcome == test.outcome && waits == test.waits &&
              confirmations == test.confirmations);
    }
}

}  // namespace

void RunNativeRestoreContract(TestState& state) {
    CheckNativeCetHandoff(state);
    CheckNativeStopCompletion(state);
    CheckNativeStopReturn(state);
    CheckNativeLaunchRelease(state);
    CheckLaunchDpcTimeout(state);
    CheckTargetWorkTimeout(state);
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
