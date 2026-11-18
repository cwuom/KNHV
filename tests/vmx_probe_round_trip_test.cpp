#include "test_support.h"

#include "knhv_vmx_probe_payload.h"

#include <memory>
#include <string.h>

namespace knhv_tests {
namespace {

using namespace knhv;

constexpr VmxProbeRoundRequest kRun{{{123, 5, 0}, 91, 2}, 17, 0xA123B456U, 100, 200};
constexpr VmxProbeRoundExit kLaunchExit{
    kRun.identity, 17, 0x1000, 0x100A, VmxProbeRoundEntry::Launch, 10, 2, 130};
constexpr VmxProbeResumeRequest kResumeRequest{kRun.identity, 18, 140};
constexpr VmxProbeRoundExit kResumeExit{
    kRun.identity, 18, 0x100C, 0x1016, VmxProbeRoundEntry::Resume, 10, 2, 160};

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
    Check(state, "resume cannot be authorized before the first exit is observed",
          Rejected(run.trip.AuthorizeResume(kResumeRequest)));
    run.WriteSlots(kRun.ticket, 0);
    const auto first = run.trip.Observe(kLaunchExit);
    Check(state, "the exact first exit awaits authorization without disclosing a continuation",
          first.action == VmxProbeRoundAction::AwaitResume && first.next_rip == 0);
    const auto permit = run.trip.AuthorizeResume(kResumeRequest);
    Check(state, "authorization returns the exact continuation once",
          permit.action == VmxProbeRoundAction::Resume && permit.next_rip == 0x100C &&
              Rejected(run.trip.AuthorizeResume(kResumeRequest)));
    run.WriteSlots(kRun.ticket, ~kRun.ticket);
    const auto second = run.trip.Observe(kResumeExit);
    Check(state, "the matching resumed CPUID exits without authorizing another resume",
          second.action == VmxProbeRoundAction::Complete && second.next_rip == 0);
    Check(state, "completion consumes the run and rejects replay or rearming",
          Rejected(run.trip.Observe(kResumeExit)) && run.Prepare() &&
              !run.trip.Begin(kRun, run.code, run.result));
}

void CheckUnauthorizedResumeExit(TestState& state) {
    ProbeRun run;
    const bool armed = run.Prepare() && run.trip.Begin(kRun, run.code, run.result);
    run.WriteSlots(kRun.ticket, 0);
    const auto first = run.trip.Observe(kLaunchExit);
    run.WriteSlots(kRun.ticket, ~kRun.ticket);
    Check(state, "a matching second exit without resume authorization is rejected",
          armed && first.action == VmxProbeRoundAction::AwaitResume &&
              Rejected(run.trip.Observe(kResumeExit)) &&
              Rejected(run.trip.AuthorizeResume(kResumeRequest)));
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
    request = kRun;
    request.deadline_tsc = request.start_tsc;
    Check(state, "an empty probe time window cannot start a round trip",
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
    bad = kLaunchExit;
    bad.observed_tsc = kRun.deadline_tsc;
    Check(state, "a first exit at the deadline cannot authorize probe resume",
          rejects(bad, kRun.ticket, 0));
    bad.observed_tsc = kRun.start_tsc - 1U;
    Check(state, "an exit observation before the trial started is rejected",
          rejects(bad, kRun.ticket, 0));
}

void CheckResumeRejections(TestState& state) {
    const auto rejects = [](const VmxProbeRoundExit& observation, u32 first, u32 second) {
        ProbeRun run;
        if (!run.Prepare() || !run.trip.Begin(kRun, run.code, run.result)) return false;
        run.WriteSlots(kRun.ticket, 0);
        if (run.trip.Observe(kLaunchExit).action != VmxProbeRoundAction::AwaitResume ||
            run.trip.AuthorizeResume(kResumeRequest).action != VmxProbeRoundAction::Resume) {
            return false;
        }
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
    bad = kResumeExit;
    bad.observed_tsc = kRun.deadline_tsc + 1U;
    Check(state, "a late resumed exit cannot complete within a new time window",
          rejects(bad, kRun.ticket, ~kRun.ticket));
    bad.observed_tsc = kResumeRequest.now_tsc - 1U;
    Check(state, "a resumed exit timestamp must not precede authorization",
          rejects(bad, kRun.ticket, ~kRun.ticket));
}

void CheckResumeAuthorizationRejections(TestState& state) {
    const auto rejects = [](const VmxProbeResumeRequest& request, u32 first_marker,
                            u32 second_marker = 0) {
        ProbeRun run;
        if (!run.Prepare() || !run.trip.Begin(kRun, run.code, run.result)) return false;
        run.WriteSlots(kRun.ticket, 0);
        if (run.trip.Observe(kLaunchExit).action != VmxProbeRoundAction::AwaitResume) return false;
        run.WriteSlots(first_marker, second_marker);
        if (!Rejected(run.trip.AuthorizeResume(request))) return false;
        run.WriteSlots(kRun.ticket, 0);
        return Rejected(run.trip.AuthorizeResume(kResumeRequest));
    };
    auto bad = kResumeRequest;
    bad.now_tsc = kRun.deadline_tsc;
    Check(state, "authorization at the trial deadline leaves no continuation",
          rejects(bad, kRun.ticket));
    bad.now_tsc = kLaunchExit.observed_tsc - 1U;
    Check(state, "a clock regression between observation and authorization aborts the trial",
          rejects(bad, kRun.ticket));
    bad = kResumeRequest;
    ++bad.identity.logical_index;
    Check(state, "a different CPU cannot authorize resume", rejects(bad, kRun.ticket));
    bad = kResumeRequest;
    ++bad.identity.generation;
    Check(state, "a different mapping generation cannot authorize resume", rejects(bad, kRun.ticket));
    bad = kResumeRequest;
    bad.entry_sequence = kRun.launch_sequence;
    Check(state, "the launch ordinal cannot authorize resume", rejects(bad, kRun.ticket));
    Check(state, "authorization requires the first result marker to remain intact",
          rejects(kResumeRequest, 0));
    Check(state, "an early second marker prevents resume authorization",
          rejects(kResumeRequest, kRun.ticket, ~kRun.ticket));
}

void CheckRoundTripAbort(TestState& state) {
    auto run = std::make_unique<ProbeRun>();
    run->trip.Abort();
    Check(state, "cancelling a scheduled probe consumes its unstarted instance",
          run->Prepare() && !run->trip.Begin(kRun, run->code, run->result));

    run = std::make_unique<ProbeRun>();
    const bool launch_armed = run->Prepare() && run->trip.Begin(kRun, run->code, run->result);
    run->trip.Abort();
    run->trip.Abort();
    run->WriteSlots(kRun.ticket, 0);
    Check(state, "aborting before the first exit rejects a matching delayed observation",
          launch_armed && Rejected(run->trip.Observe(kLaunchExit)));
    Check(state, "aborting a launch prevents rearming its retired instance",
          run->Prepare() && !run->trip.Begin(kRun, run->code, run->result));

    run = std::make_unique<ProbeRun>();
    const bool resume_armed = run->Prepare() && run->trip.Begin(kRun, run->code, run->result);
    run->WriteSlots(kRun.ticket, 0);
    const auto launch_exit = run->trip.Observe(kLaunchExit);
    const auto authorization = run->trip.AuthorizeResume(kResumeRequest);
    run->trip.Abort();
    run->WriteSlots(kRun.ticket, ~kRun.ticket);
    Check(state, "aborting between entries rejects a matching delayed resume observation",
          resume_armed && launch_exit.action == VmxProbeRoundAction::AwaitResume &&
              authorization.action == VmxProbeRoundAction::Resume &&
              Rejected(run->trip.Observe(kResumeExit)));

    run = std::make_unique<ProbeRun>();
    const bool ready_armed = run->Prepare() && run->trip.Begin(kRun, run->code, run->result);
    run->WriteSlots(kRun.ticket, 0);
    const auto ready = run->trip.Observe(kLaunchExit);
    run->trip.Abort();
    Check(state, "cancelling a ready trial suppresses resume authorization",
          ready_armed && ready.action == VmxProbeRoundAction::AwaitResume &&
              Rejected(run->trip.AuthorizeResume(kResumeRequest)));
}

}  // namespace

void RunVmxProbeRoundTripContract(TestState& state) {
    CheckRoundTrip(state);
    CheckUnauthorizedResumeExit(state);
    CheckBeginRejections(state);
    CheckLaunchRejections(state);
    CheckResumeRejections(state);
    CheckResumeAuthorizationRejections(state);
    CheckRoundTripAbort(state);
}

}  // namespace knhv_tests
