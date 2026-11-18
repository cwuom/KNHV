#include "test_support.h"

#include "knhv_vmx_probe_payload.h"

#include <string.h>

namespace knhv_tests {
namespace {

using namespace knhv;

constexpr VmxProbeRoundRequest kRun{{{123, 5, 0}, 91, 2}, 17, 0xA123B456U};
constexpr VmxProbeRoundExit kLaunchExit{
    kRun.identity, 17, 0x1000, 0x100A, VmxProbeRoundEntry::Launch, 10, 2};
constexpr VmxProbeRoundExit kResumeExit{
    kRun.identity, 18, 0x100C, 0x1016, VmxProbeRoundEntry::Resume, 10, 2};

struct ProbeRun {
    VmxProbePayloadPage code = {};
    VmxProbePayloadPage result = {};
    VmxProbeRoundTrip trip;

    bool Prepare() {
        return PrepareVmxProbePayload(kRun.ticket, code, result);
    }

    void WriteSlots(u32 first, u32 second) {
        const u32 slots[] = {first, second};
        memcpy(result, slots, sizeof(slots));
    }
};

bool Rejected(const VmxProbeRoundDecision& decision) {
    return decision.action == VmxProbeRoundAction::Reject && decision.next_rip == 0;
}

void CheckRoundTrip(TestState& state) {
    ProbeRun run;
    Check(state, "probe exit before a prepared launch cannot produce a continuation",
          Rejected(run.trip.Observe(kLaunchExit)));
    Check(state, "the round trip binds the prepared result page once",
          run.Prepare() && run.trip.Begin(kRun, run.code, run.result) &&
              !run.trip.Begin(kRun, run.code, run.result));
    run.WriteSlots(kRun.ticket, 0);
    const auto first = run.trip.Observe(kLaunchExit);
    Check(state, "the exact first CPUID result authorizes one resume at its next RIP",
          first.action == VmxProbeRoundAction::Resume && first.next_rip == 0x100C);
    run.WriteSlots(kRun.ticket, ~kRun.ticket);
    const auto second = run.trip.Observe(kResumeExit);
    Check(state, "the matching resumed CPUID exits without authorizing another resume",
          second.action == VmxProbeRoundAction::Complete && second.next_rip == 0);
    Check(state, "completion consumes the run and rejects replay or rearming",
          Rejected(run.trip.Observe(kResumeExit)) && run.Prepare() &&
              !run.trip.Begin(kRun, run.code, run.result));
}

void CheckBeginRejections(TestState& state) {
    ProbeRun run;
    const bool prepared = run.Prepare();
    run.result[4] = 1U;
    Check(state, "the round trip rejects a result page with stale markers",
          prepared && !run.trip.Begin(kRun, run.code, run.result));
    auto request = kRun;
    request.launch_sequence = ~u64{0};
    Check(state, "the round trip rejects a launch sequence that would wrap on resume",
          run.Prepare() && !run.trip.Begin(request, run.code, run.result));
    request = kRun;
    request.identity.session.generation = 0;
    Check(state, "the round trip requires a valid session generation",
          !run.trip.Begin(request, run.code, run.result));
}

void CheckLaunchRejections(TestState& state) {
    const auto rejects = [](const VmxProbeRoundExit& observation, u32 first, u32 second) {
        ProbeRun run;
        if (!run.Prepare() || !run.trip.Begin(kRun, run.code, run.result)) return false;
        run.WriteSlots(first, second);
        if (!Rejected(run.trip.Observe(observation))) return false;
        run.WriteSlots(kRun.ticket, 0);
        return Rejected(run.trip.Observe(kLaunchExit));
    };
    auto bad = kLaunchExit;
    bad.raw_reason |= 0x80000000U;
    Check(state, "a failed-entry reason with the same basic reason aborts the probe",
          rejects(bad, kRun.ticket, 0));
    bad = kLaunchExit;
    ++bad.identity.generation;
    Check(state, "a previous mapping generation cannot authorize probe resume",
          rejects(bad, kRun.ticket, 0));
    bad = kLaunchExit;
    ++bad.identity.logical_index;
    Check(state, "a CPUID exit on a different CPU cannot authorize probe resume",
          rejects(bad, kRun.ticket, 0));
    bad = kLaunchExit;
    ++bad.guest_rip;
    Check(state, "a CPUID exit at an unexpected RIP cannot authorize probe resume",
          rejects(bad, kRun.ticket, 0));
    bad = kLaunchExit;
    bad.instruction_bytes = 3;
    Check(state, "a wrong instruction length cannot authorize probe resume",
          rejects(bad, kRun.ticket, 0));
    Check(state, "a stale first marker or a premature second marker aborts the probe",
          rejects(kLaunchExit, kRun.ticket - 1U, 0) &&
              rejects(kLaunchExit, kRun.ticket, ~kRun.ticket));
    Check(state, "the second observation cannot substitute for the first",
          rejects(kResumeExit, kRun.ticket, ~kRun.ticket));
}

void CheckResumeRejections(TestState& state) {
    const auto rejects = [](const VmxProbeRoundExit& observation, u32 first, u32 second) {
        ProbeRun run;
        if (!run.Prepare() || !run.trip.Begin(kRun, run.code, run.result)) return false;
        run.WriteSlots(kRun.ticket, 0);
        if (run.trip.Observe(kLaunchExit).action != VmxProbeRoundAction::Resume) return false;
        run.WriteSlots(first, second);
        return Rejected(run.trip.Observe(observation)) && Rejected(run.trip.Observe(kResumeExit));
    };
    auto bad = kResumeExit;
    bad.entry_rip = 0x1000;
    Check(state, "a resumed trial must use the authorized continuation address",
          rejects(bad, kRun.ticket, ~kRun.ticket));
    bad = kResumeExit;
    bad.entry_sequence = 17;
    Check(state, "the launch entry sequence cannot be reused for resume",
          rejects(bad, kRun.ticket, ~kRun.ticket));
    bad = kResumeExit;
    ++bad.identity.session.generation;
    Check(state, "resume must use the original session generation",
          rejects(bad, kRun.ticket, ~kRun.ticket));
    Check(state, "resume must preserve the first marker and write the second",
          rejects(kResumeExit, 0, ~kRun.ticket) && rejects(kResumeExit, kRun.ticket, 0));
    Check(state, "replaying the launch cannot authorize another continuation",
          rejects(kLaunchExit, kRun.ticket, 0));
}

}  // namespace

void RunVmxProbeRoundTripContract(TestState& state) {
    CheckRoundTrip(state);
    CheckBeginRejections(state);
    CheckLaunchRejections(state);
    CheckResumeRejections(state);
}

}  // namespace knhv_tests
