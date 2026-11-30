#include "test_support.h"
#include "knhv_native_startup_preparation.h"

#include <atomic>
#include <limits>

namespace knhv_tests {
namespace {
using namespace knhv;
using Boundary = NativeStartupProbeBoundary;

NativeStartupPreparationBoundary Cpuid(long long count = 1) {
    return {10, count, true, true, true};
}

NativeStartupEntryState IdleEntry() { return {true, true, 0, 0, 0, 0}; }

void CheckPreparationBoundary(TestState& state) {
    Check(state, "an uninitialized startup boundary cannot authorize preparation",
        !IsNativeStartupPreparationBoundary({}));
    for (const long long count : {1LL, 2LL, 3LL, 0x100000001LL, (std::numeric_limits<long long>::max)()}) {
        const auto boundary = Cpuid(count);
        Check(state, "every positive normal CPUID owner boundary may retry uncompleted startup preparation",
            IsNativeStartupPreparationBoundary(boundary));
        Check(state, "checking a startup boundary preserves its signed count and identity inputs",
            boundary.reason == 10 && boundary.exit_count == count && boundary.starting && boundary.owner && boundary.launched);
    }
    for (const long long count : {0LL, -1LL, (std::numeric_limits<long long>::min)()})
        Check(state, "zero and negative signed exit counts never authorize startup preparation",
            !IsNativeStartupPreparationBoundary(Cpuid(count)));
    for (const u32 reason : {0U, 1U, 12U, 33U, 34U, 41U, 0x8000000AU, 0x80000021U, 0x1000AU, ~u32{0}}) {
        auto boundary = Cpuid(); boundary.reason = reason;
        Check(state, "NMI asynchronous failed-entry and flagged reasons gain no first-exit exception",
            !IsNativeStartupPreparationBoundary(boundary));
    }
    for (u32 fault = 0; fault < 3; ++fault) {
        auto boundary = Cpuid(3);
        if (fault == 0) boundary.starting = false;
        if (fault == 1) boundary.owner = false;
        if (fault == 2) boundary.launched = false;
        Check(state, "foreign CPU lifecycle or unlaunched state cannot authorize later CPUID preparation",
            !IsNativeStartupPreparationBoundary(boundary));
    }
}

void CheckProbeBoundary(TestState& state) {
    const auto idle = IdleEntry();
    Check(state, "an idle NMI owner with four successfully read empty fields is probe ready",
        ClassifyNativeStartupProbeBoundary(idle) == Boundary::Ready);
    Check(state, "an uninitialized entry-state snapshot defers without claiming a read failure",
        ClassifyNativeStartupProbeBoundary({}) == Boundary::Deferred);
    for (const bool fields_read : {false, true}) {
        auto busy_nmi = idle;
        busy_nmi.nmi_idle = false; busy_nmi.fields_read = fields_read;
        busy_nmi.entry_info = ~u64{0};
        Check(state, "NMI ownership defers before field-read success or stale field contents are considered",
            ClassifyNativeStartupProbeBoundary(busy_nmi) == Boundary::Deferred);
    }
    auto failed_read = idle; failed_read.fields_read = false;
    Check(state, "a VMCS field-read failure with idle NMI ownership is terminal",
        ClassifyNativeStartupProbeBoundary(failed_read) == Boundary::ReadFailed);
    failed_read.pending_debug = 1;
    Check(state, "field-read failure takes precedence over unread busy event values",
        ClassifyNativeStartupProbeBoundary(failed_read) == Boundary::ReadFailed);
    for (u32 field = 0; field < 4; ++field) {
        for (const u64 value : {1ULL, 0x80000000ULL, 1ULL << 63}) {
            auto pending = idle;
            if (field == 0) pending.entry_info = value;
            if (field == 1) pending.interruptibility = value;
            if (field == 2) pending.activity = value;
            if (field == 3) pending.pending_debug = value;
            Check(state, "any nonzero entry event blocking activity or pending-debug value defers preparation",
                ClassifyNativeStartupProbeBoundary(pending) == Boundary::Deferred);
            Check(state, "probe classification leaves the supplied event snapshot unchanged",
                pending.nmi_idle && pending.fields_read &&
                pending.entry_info + pending.interruptibility + pending.activity + pending.pending_debug == value);
        }
    }
}

enum class AttemptState { Idle, Active, Complete, Failed };

// this models the caller's one-shot claim without modeling L2 execution or resource readiness
struct AttemptModel {
    std::atomic<AttemptState> phase{AttemptState::Idle};
    u32 attempts = 0;
    void Observe(const NativeStartupPreparationBoundary& boundary, const NativeStartupEntryState& entry) {
        if (!IsNativeStartupPreparationBoundary(boundary) || phase.load() != AttemptState::Idle) return;
        const auto classification = ClassifyNativeStartupProbeBoundary(entry);
        if (classification == Boundary::Deferred) return;
        auto expected = AttemptState::Idle;
        const auto next = classification == Boundary::Ready ? AttemptState::Active : AttemptState::Failed;
        if (phase.compare_exchange_strong(expected, next) && next == AttemptState::Active) ++attempts;
    }
    void Finish(bool succeeded) {
        auto expected = AttemptState::Active;
        phase.compare_exchange_strong(expected, succeeded ? AttemptState::Complete : AttemptState::Failed);
    }
};

void CheckDeferredSequence(TestState& state) {
    AttemptModel model;
    auto first_nmi = Cpuid(); first_nmi.reason = 0;
    model.Observe(first_nmi, {});
    Check(state, "an initial NMI exit neither attempts preparation nor consumes the idle one-shot state",
        model.attempts == 0 && model.phase.load() == AttemptState::Idle);
    auto pending = IdleEntry(); pending.entry_info = 0x80000202U;
    model.Observe(Cpuid(2), pending);
    Check(state, "a pending event at the second CPUID boundary leaves preparation available for retry",
        model.attempts == 0 && model.phase.load() == AttemptState::Idle);
    model.Observe(Cpuid(3), IdleEntry());
    Check(state, "the drained third CPUID boundary claims exactly one preparation attempt",
        model.attempts == 1 && model.phase.load() == AttemptState::Active);
    model.Observe(Cpuid(4), IdleEntry());
    Check(state, "an active preparation is never claimed again at a later eligible boundary",
        model.attempts == 1 && model.phase.load() == AttemptState::Active);
    model.Finish(true);
    model.Observe(Cpuid(5), IdleEntry());
    Check(state, "a completed preparation remains complete without another attempt",
        model.attempts == 1 && model.phase.load() == AttemptState::Complete);
}

void CheckTerminalSequence(TestState& state) {
    AttemptModel model;
    auto pending = IdleEntry(); pending.interruptibility = 8;
    model.Observe(Cpuid(), pending);
    Check(state, "a busy first CPUID boundary defers instead of making the one-shot permanently failed",
        model.attempts == 0 && model.phase.load() == AttemptState::Idle);
    model.Observe(Cpuid(2), IdleEntry());
    model.Finish(false);
    model.Observe(Cpuid(3), IdleEntry());
    Check(state, "a genuinely failed attempt remains terminal when a later CPUID is safe",
        model.attempts == 1 && model.phase.load() == AttemptState::Failed);
    AttemptModel read_failure;
    auto unread = IdleEntry(); unread.fields_read = false;
    read_failure.Observe(Cpuid(), unread);
    read_failure.Observe(Cpuid(2), IdleEntry());
    Check(state, "field-read failure cannot be reset into a new startup attempt",
        read_failure.attempts == 0 && read_failure.phase.load() == AttemptState::Failed);
    AttemptModel nmi;
    auto nmi_busy = IdleEntry(); nmi_busy.nmi_idle = false;
    nmi.Observe(Cpuid(), nmi_busy);
    nmi.Observe(Cpuid(2), IdleEntry());
    Check(state, "an NMI owner that later becomes idle permits one later preparation claim",
        nmi.attempts == 1 && nmi.phase.load() == AttemptState::Active);
    AttemptModel first;
    first.Observe(Cpuid(), IdleEntry());
    Check(state, "an already safe first normal CPUID boundary keeps its existing preparation behavior",
        first.attempts == 1 && first.phase.load() == AttemptState::Active);
}
}  // namespace

void RunNativeStartupPreparationContract(TestState& state) {
    CheckPreparationBoundary(state);
    CheckProbeBoundary(state);
    CheckDeferredSequence(state);
    CheckTerminalSequence(state);
}
}  // namespace knhv_tests
