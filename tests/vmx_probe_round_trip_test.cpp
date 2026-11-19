#include "test_support.h"
#include "vmx_probe_backing_fixture.h"

#include <memory>
#include <string.h>

namespace knhv_tests {
namespace {

using namespace knhv;

constexpr VmxProbeEptIdentity kRunIdentity{{123, 5, 0}, 91, 2};
constexpr VmxProbeRoundRequest kRun{kRunIdentity, 17, 0xA123B456U, 100, 200,
                                   kRunIdentity.generation};
constexpr VmxProbeHardwareBinding kHardware{kRun.identity, kRun.launch_sequence, kProbeVmcsFrame,
                                            kProbeBackingEptPointer};
constexpr VmxProbeTimerCapability kTimer{kRun.capability_generation, kRun.identity.logical_index,
                                         kProbeBackingTimerRateShift};
constexpr VmxProbeEntryRequest kLaunchRequest{kRun.identity, 17, 110, VmxProbeRoundEntry::Launch};
constexpr VmxProbeRoundExit kLaunchExit{
    kRun.identity, 17, 0x1000, 0x100A, VmxProbeRoundEntry::Launch, 10, 2, 130,
    kHardware.vmcs_frame, kHardware.ept_pointer};
constexpr VmxProbeEntryRequest kResumeRequest{kRun.identity, 18, 140, VmxProbeRoundEntry::Resume};
constexpr VmxProbeRoundExit kResumeExit{
    kRun.identity, 18, 0x100C, 0x1016, VmxProbeRoundEntry::Resume, 10, 2, 160,
    kHardware.vmcs_frame, kHardware.ept_pointer};

struct ProbeRun {
    VmxProbePayloadPage code = {};
    VmxProbePayloadPage result = {};
    VmxProbeRoundTrip trip;
    std::unique_ptr<ProbeBackingFixture> backing;

    bool Prepare() {
        return PrepareVmxProbePayload(kRun.ticket, code, result);
    }

    bool Start() {
        return Prepare() && trip.Begin(kRun, code, result) &&
               Retain() &&
               Authorize(kLaunchRequest, kTimer).action == VmxProbeRoundAction::Launch;
    }

    bool StartResume() {
        if (!Start()) return false;
        WriteSlots(kRun.ticket, 0);
        return Observe(kLaunchExit).action == VmxProbeRoundAction::AwaitResume &&
               Authorize(kResumeRequest, kTimer).action == VmxProbeRoundAction::Resume;
    }

    ProbeBackingFixture& Backing() {
        if (!backing) backing = std::make_unique<ProbeBackingFixture>(kRun.identity, code, result);
        return *backing;
    }

    bool Retain() {
        return trip.RetainForHardware(kHardware, Backing().View());
    }

    VmxProbeRoundDecision Authorize(const VmxProbeEntryRequest& request,
                                   const VmxProbeTimerCapability& capability) {
        if (backing) (void)trip.VerifyEntryBacking(kHardware, backing->View());
        return trip.AuthorizeEntry(request, capability);
    }

    VmxProbeRoundDecision Observe(const VmxProbeRoundExit& observation) {
        return trip.Observe(observation, Backing().View());
    }

    void WriteSlots(u32 first, u32 second) {
        const u32 slots[] = {first, second};
        memcpy(result, slots, sizeof(slots));
    }
};

bool HasNoEntryPermit(const VmxProbeRoundDecision& decision) {
    return decision.next_rip == 0 && decision.timer.initial_count == 0 &&
           decision.timer.bounded_tsc_ticks == 0 && decision.timer.required_pin_controls == 0 &&
           decision.timer.request.entry_sequence == 0;
}

bool Rejected(const VmxProbeRoundDecision& decision) {
    return decision.action == VmxProbeRoundAction::Reject && HasNoEntryPermit(decision);
}

void CheckSoftwareProbeBacking(TestState& state) {
    ProbeRun run;
    const bool prepared = run.Prepare();
    auto& fixture = run.Backing();
    auto backing = fixture.View();
    backing.vmcs = nullptr;
    const auto verify = [&](const VmxProbeEptIdentity& identity) {
        return VerifyVmxProbePreparedBacking(backing, identity, kHardware.ept_pointer,
                                             kRun.ticket, run.code, run.result);
    };
    Check(state, "a software probe can verify prepared pages without retaining a VMCS",
          prepared && verify(kRun.identity) == VmxProbeBackingStatus::Ready);
    auto stale = kRun.identity;
    --stale.generation;
    const auto reads = fixture.read_calls;
    Check(state, "software verification does not read tables from the wrong generation",
          verify(stale) == VmxProbeBackingStatus::EptRejected && fixture.read_calls == reads);
    run.WriteSlots(kRun.ticket, 0);
    Check(state, "software verification rejects a result page with an existing marker",
          verify(kRun.identity) == VmxProbeBackingStatus::PayloadRejected);
    run.WriteSlots(0, 0);
    fixture.result = &run.code;
    Check(state, "software verification still requires the result page to match its registered frame",
          verify(kRun.identity) == VmxProbeBackingStatus::PayloadRejected);
    run.WriteSlots(kRun.ticket, 0);
    const auto lookups = fixture.lookup_calls;
    Check(state, "software verification resolves both payload pages before checking stale contents",
          verify(kRun.identity) == VmxProbeBackingStatus::PayloadRejected &&
              fixture.lookup_calls == lookups + 2U);
}

void CheckRoundTrip(TestState& state) {
    ProbeRun run;
    Check(state, "probe exit before a prepared launch cannot produce a continuation",
          Rejected(run.Observe(kLaunchExit)));
    Check(state, "the round trip binds the prepared result page once",
          run.Prepare() && run.trip.Begin(kRun, run.code, run.result) &&
              !run.trip.Begin(kRun, run.code, run.result) &&
              run.Retain());
    const auto launch = run.Authorize(kLaunchRequest, kTimer);
    Check(state, "launch authorizes the first RIP and a countdown within the remaining budget",
          launch.action == VmxProbeRoundAction::Launch && launch.next_rip == 0x1000 &&
              launch.timer.request.session_id == kRun.identity.session.client_id &&
              launch.timer.request.logical_index == kRun.identity.logical_index &&
              launch.timer.request.capability_generation == kRun.capability_generation &&
              launch.timer.request.entry_sequence == kLaunchRequest.entry_sequence &&
              launch.timer.request.budget_tsc_ticks == 90 && launch.timer.initial_count == 11 &&
              launch.timer.bounded_tsc_ticks == 88 &&
              launch.timer.required_pin_controls == kVmxPinActivatePreemptionTimer);
    Check(state, "launch authorization can only be issued once",
          Rejected(run.Authorize(kLaunchRequest, kTimer)));
    Check(state, "resume cannot be authorized before the first exit is observed",
          Rejected(run.Authorize(kResumeRequest, kTimer)));
    run.WriteSlots(kRun.ticket, 0);
    const auto reads_before_first = run.Backing().read_calls;
    const auto lookups_before_first = run.Backing().lookup_calls;
    const auto first = run.Observe(kLaunchExit);
    Check(state, "the exact first exit awaits authorization without disclosing a continuation",
          first.action == VmxProbeRoundAction::AwaitResume && HasNoEntryPermit(first));
    Check(state, "the first exit resolves the result once and leaves tables for the next entry check",
          run.Backing().read_calls == reads_before_first &&
              run.Backing().lookup_calls == lookups_before_first + 1U);
    run.Backing().guest_copy.entries[3][3] |= (1ULL << 5) | (1ULL << 6);
    const auto permit = run.Authorize(kResumeRequest, kTimer);
    Check(state, "resume accepts guest A/D updates and uses the same deadline once",
          permit.action == VmxProbeRoundAction::Resume && permit.next_rip == 0x100C &&
              permit.timer.request.entry_sequence == kResumeRequest.entry_sequence &&
              permit.timer.request.budget_tsc_ticks == 60 && permit.timer.initial_count == 7 &&
              permit.timer.bounded_tsc_ticks == 56 &&
              Rejected(run.Authorize(kResumeRequest, kTimer)));
    run.WriteSlots(kRun.ticket, ~kRun.ticket);
    const auto second = run.Observe(kResumeExit);
    Check(state, "the matching resumed CPUID exits without authorizing another resume",
          second.action == VmxProbeRoundAction::Complete && HasNoEntryPermit(second));
    Check(state, "a complete exit trace still requires hardware recovery before releasing pages",
          !run.trip.TryReleasePages());
    Check(state, "completion consumes the run and rejects replay or rearming",
          Rejected(run.Observe(kResumeExit)) && run.Prepare() &&
              !run.trip.Begin(kRun, run.code, run.result));
}

void CheckUnboundHardwareEntry(TestState& state) {
    ProbeRun run;
    const bool armed = run.Prepare() && run.trip.Begin(kRun, run.code, run.result);
    Check(state, "launch requires a retained hardware binding before issuing a permit",
          armed && Rejected(run.Authorize(kLaunchRequest, kTimer)));
}

void CheckUnauthorizedLaunchExit(TestState& state) {
    ProbeRun run;
    const bool armed = run.Prepare() && run.trip.Begin(kRun, run.code, run.result) &&
                       run.Retain();
    run.WriteSlots(kRun.ticket, 0);
    Check(state, "a matching first exit without launch authorization is rejected",
          armed && Rejected(run.Observe(kLaunchExit)) &&
              run.Prepare() && Rejected(run.Authorize(kLaunchRequest, kTimer)));
}

void CheckUnauthorizedResumeExit(TestState& state) {
    ProbeRun run;
    const bool armed = run.Start();
    run.WriteSlots(kRun.ticket, 0);
    const auto first = run.Observe(kLaunchExit);
    run.WriteSlots(kRun.ticket, ~kRun.ticket);
    Check(state, "a matching second exit without resume authorization is rejected",
          armed && first.action == VmxProbeRoundAction::AwaitResume &&
              Rejected(run.Observe(kResumeExit)) &&
              Rejected(run.Authorize(kResumeRequest, kTimer)));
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
    request = kRun;
    request.capability_generation = 0;
    Check(state, "the round trip requires a bound timer capability generation",
          !run.trip.Begin(request, run.code, run.result));
}

void CheckLaunchRejections(TestState& state) {
    const auto rejects = [](const VmxProbeRoundExit& observation, u32 first, u32 second) {
        ProbeRun run;
        if (!run.Start()) return false;
        run.WriteSlots(first, second);
        if (!Rejected(run.Observe(observation))) return false;
        run.WriteSlots(kRun.ticket, 0);
        return Rejected(run.Observe(kLaunchExit));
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
    bad.observed_tsc = kLaunchRequest.now_tsc - 1U;
    Check(state, "a first exit timestamp must not precede launch authorization",
          rejects(bad, kRun.ticket, 0));
}

void CheckResumeRejections(TestState& state) {
    const auto rejects = [](const VmxProbeRoundExit& observation, u32 first, u32 second) {
        ProbeRun run;
        if (!run.Start()) return false;
        run.WriteSlots(kRun.ticket, 0);
        if (run.Observe(kLaunchExit).action != VmxProbeRoundAction::AwaitResume ||
            run.Authorize(kResumeRequest, kTimer).action != VmxProbeRoundAction::Resume) {
            return false;
        }
        run.WriteSlots(first, second);
        return Rejected(run.Observe(observation)) && Rejected(run.Observe(kResumeExit));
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
    const auto rejects = [](const VmxProbeEntryRequest& request, u32 first_marker,
                            u32 second_marker = 0) {
        ProbeRun run;
        if (!run.Start()) return false;
        run.WriteSlots(kRun.ticket, 0);
        if (run.Observe(kLaunchExit).action != VmxProbeRoundAction::AwaitResume) return false;
        run.WriteSlots(first_marker, second_marker);
        if (!Rejected(run.Authorize(request, kTimer))) return false;
        run.WriteSlots(kRun.ticket, 0);
        return Rejected(run.Authorize(kResumeRequest, kTimer));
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

void CheckLaunchAuthorizationRejections(TestState& state) {
    const auto rejects = [](const VmxProbeEntryRequest& entry,
                            const VmxProbeTimerCapability& timer, u8 result_byte = 0) {
        ProbeRun run;
        if (!run.Prepare() || !run.trip.Begin(kRun, run.code, run.result) ||
            !run.Retain()) return false;
        run.result[0] = result_byte;
        if (!Rejected(run.Authorize(entry, timer))) return false;
        return run.Prepare() && Rejected(run.Authorize(kLaunchRequest, kTimer));
    };
    auto wrong_cpu = kTimer;
    ++wrong_cpu.logical_index;
    Check(state, "a timer sample from another CPU cannot authorize launch",
          rejects(kLaunchRequest, wrong_cpu));
    auto stale_sample = kTimer;
    --stale_sample.generation;
    Check(state, "a stale timer generation is rejected even when the EPT generation matches",
          rejects(kLaunchRequest, stale_sample));
    auto changed_rate = kTimer;
    --changed_rate.rate_shift;
    Check(state, "a timer rate that contradicts the retained CPU sample cannot authorize launch",
          rejects(kLaunchRequest, changed_rate));
    auto wrong_stage = kLaunchRequest;
    wrong_stage.entry = VmxProbeRoundEntry::Resume;
    Check(state, "a resume request cannot consume the launch ordinal",
          rejects(wrong_stage, kTimer));
    auto early = kLaunchRequest;
    early.now_tsc = kRun.start_tsc - 1U;
    Check(state, "launch authorization cannot precede the trial start", rejects(early, kTimer));
    Check(state, "launch authorization requires a clean result page",
          rejects(kLaunchRequest, kTimer, 1));
}

void CheckResumeBudgetExhaustion(TestState& state) {
    const auto rejects = [](u64 ticks_left) {
        ProbeRun run;
        if (!run.Start()) return false;
        run.WriteSlots(kRun.ticket, 0);
        auto late = kResumeRequest;
        late.now_tsc = kRun.deadline_tsc - ticks_left;
        return run.Observe(kLaunchExit).action == VmxProbeRoundAction::AwaitResume &&
               Rejected(run.Authorize(late, kTimer)) &&
               Rejected(run.Authorize(kResumeRequest, kTimer));
    };
    constexpr u64 quantum = 1ULL << kTimer.rate_shift;
    Check(state, "a positive budget below one timer quantum cannot authorize resume",
          rejects(quantum - 1U));
    Check(state, "rounding the remaining budget to a count of one cannot authorize resume",
          rejects(2U * quantum - 1U));
}

void CheckResumeTimerRateChange(TestState& state) {
    ProbeRun run;
    const bool armed = run.Start();
    run.WriteSlots(kRun.ticket, 0);
    const auto first = run.Observe(kLaunchExit);
    auto changed_rate = kTimer;
    --changed_rate.rate_shift;
    Check(state, "a changed timer rate within the same capability generation aborts resume",
          armed && first.action == VmxProbeRoundAction::AwaitResume &&
              Rejected(run.Authorize(kResumeRequest, changed_rate)) &&
              Rejected(run.Authorize(kResumeRequest, kTimer)));
}

void CheckRoundTripAbort(TestState& state) {
    auto run = std::make_unique<ProbeRun>();
    run->trip.Abort();
    Check(state, "cancelling a scheduled probe consumes its unstarted instance",
          run->Prepare() && !run->trip.Begin(kRun, run->code, run->result));

    run = std::make_unique<ProbeRun>();
    const bool launch_armed = run->Start();
    run->trip.Abort();
    run->trip.Abort();
    run->WriteSlots(kRun.ticket, 0);
    Check(state, "aborting before the first exit rejects a matching delayed observation",
          launch_armed && Rejected(run->Observe(kLaunchExit)));
    Check(state, "aborting a launch prevents rearming its retired instance",
          run->Prepare() && !run->trip.Begin(kRun, run->code, run->result));

    run = std::make_unique<ProbeRun>();
    const bool resume_armed = run->Start();
    run->WriteSlots(kRun.ticket, 0);
    const auto launch_exit = run->Observe(kLaunchExit);
    const auto authorization = run->Authorize(kResumeRequest, kTimer);
    run->trip.Abort();
    run->WriteSlots(kRun.ticket, ~kRun.ticket);
    Check(state, "aborting between entries rejects a matching delayed resume observation",
          resume_armed && launch_exit.action == VmxProbeRoundAction::AwaitResume &&
              authorization.action == VmxProbeRoundAction::Resume &&
              Rejected(run->Observe(kResumeExit)));

    run = std::make_unique<ProbeRun>();
    const bool ready_armed = run->Start();
    run->WriteSlots(kRun.ticket, 0);
    const auto ready = run->Observe(kLaunchExit);
    run->trip.Abort();
    Check(state, "cancelling a ready trial suppresses resume authorization",
          ready_armed && ready.action == VmxProbeRoundAction::AwaitResume &&
              Rejected(run->Authorize(kResumeRequest, kTimer)));
}

void CheckReleaseWithoutPreparedPages(TestState& state) {
    VmxProbeRoundTrip empty;
    const bool initially_denied = !empty.TryReleasePages();
    empty.Abort();
    Check(state, "cancelling an empty trial cannot issue a release permit",
          initially_denied && !empty.TryReleasePages());

    ProbeRun run;
    auto invalid = kRun;
    invalid.launch_sequence = 0;
    const bool rejected = run.Prepare() && !run.trip.Begin(invalid, run.code, run.result);
    run.trip.Abort();
    Check(state, "cancelling after a rejected Begin cannot release pages",
          rejected && !run.trip.TryReleasePages() && !run.trip.Begin(kRun, run.code, run.result));
}

void CheckUnpublishedPageRelease(TestState& state) {
    ProbeRun run;
    const bool prepared = run.Prepare() && run.trip.Begin(kRun, run.code, run.result);
    auto mismatched = kHardware;
    ++mismatched.launch_sequence;
    Check(state, "preparing unpublished pages still requires retiring the trial first",
          prepared && !run.trip.RetainForHardware(mismatched, run.Backing().View()) &&
              !run.trip.TryReleasePages());
    run.trip.Abort();
    Check(state, "an unpublished trial allows exactly one page release", run.trip.TryReleasePages());
    run.trip.Abort();
    Check(state, "repeated cancellation cannot reissue a page release",
          !run.trip.TryReleasePages() && !run.Retain());
}

void CheckChangedLaunchPayload(TestState& state) {
    ProbeRun run;
    const bool prepared = run.Prepare() && run.trip.Begin(kRun, run.code, run.result) &&
                          run.Retain();
    run.code[0] ^= 1U;
    Check(state, "launch rejects a changed byte in the retained code page",
          prepared && Rejected(run.Authorize(kLaunchRequest, kTimer)) &&
              !run.trip.TryReleasePages());
}

void CheckResidentPayloadBinding(TestState& state) {
    ProbeRun run;
    auto replacement = std::make_unique<ProbeRun>();
    const bool prepared = run.Prepare() && run.trip.Begin(kRun, run.code, run.result) &&
                          replacement->Prepare();
    auto& fixture = run.Backing();
    auto view = fixture.View();
    const auto rejects_payload = [&] {
        return run.trip.CheckResidentBacking(view, kHardware.ept_pointer) ==
                   VmxProbeBackingStatus::PayloadRejected &&
               !run.trip.RetainForHardware(kHardware, view);
    };
    fixture.code = &replacement->code;
    Check(state, "matching bytes in a different resident code object cannot retain the trial",
          prepared && rejects_payload());
    fixture.code = &run.code;
    fixture.result = &replacement->result;
    Check(state, "a different zeroed resident result object cannot retain the trial",
          rejects_payload());
    fixture.result = &run.result;
    const auto lookup = view.lookup_payload;
    view.lookup_payload = nullptr;
    Check(state, "a missing owned payload lookup prevents retaining the trial", rejects_payload());
    view.lookup_payload = lookup;
    run.code[kVmxProbePayloadCodeBytes] ^= 1U;
    Check(state, "binding rechecks the payload contents after Begin", rejects_payload());
    Check(state, "only the original prepared payload objects can retain the verified backing",
          run.Prepare() && run.Retain());
}

void CheckResidentPagingBinding(TestState& state) {
    ProbeRun run;
    const bool prepared = run.Prepare() && run.trip.Begin(kRun, run.code, run.result);
    auto& fixture = run.Backing();
    auto view = fixture.View();
    view.nx_supported = false;
    Check(state, "unknown NX support prevents retaining an otherwise verified EPT",
          prepared && run.trip.CheckResidentBacking(view, kHardware.ept_pointer) ==
                          VmxProbeBackingStatus::NxUnavailable &&
              !run.trip.RetainForHardware(kHardware, view));
    view.nx_supported = true;
    fixture.guest_copy.entries[0][0] = 0;
    Check(state, "EPT verification alone cannot retain a probe with invalid guest backing",
          run.trip.CheckResidentBacking(view, kHardware.ept_pointer) ==
                  VmxProbeBackingStatus::GuestRejected &&
              !run.trip.RetainForHardware(kHardware, view));
}

void CheckHardwareBinding(TestState& state) {
    ProbeRun run;
    const bool prepared = run.Prepare() && run.trip.Begin(kRun, run.code, run.result);
    const auto backing = run.Backing().View();
    auto wrong_cpu = kHardware;
    ++wrong_cpu.identity.logical_index;
    auto stale_sequence = kHardware;
    --stale_sequence.launch_sequence;
    auto missing_vmcs = kHardware;
    missing_vmcs.vmcs_frame = 0;
    auto invalid_eptp = kHardware;
    invalid_eptp.ept_pointer &= kEptPageSize - 1U;
    Check(state, "retention rejects foreign or incomplete bindings before first use",
          prepared && !run.trip.RetainForHardware(wrong_cpu, backing) &&
              !run.trip.RetainForHardware(stale_sequence, backing) &&
              !run.trip.RetainForHardware(missing_vmcs, backing) &&
              !run.trip.RetainForHardware(invalid_eptp, backing));
    const auto other_cpu = std::make_unique<ProbeBackingFixture>(wrong_cpu.identity, run.code,
                                                                  run.result);
    auto stale_identity = kRun.identity;
    --stale_identity.generation;
    const auto stale = std::make_unique<ProbeBackingFixture>(stale_identity, run.code, run.result);
    auto other_root = kHardware;
    other_root.ept_pointer += kEptPageSize;
    Check(state, "retention requires current backing for this CPU, generation and EPTP",
          other_cpu->View().image.ept_pointer == kHardware.ept_pointer &&
              stale->View().image.ept_pointer == kHardware.ept_pointer &&
              !run.trip.RetainForHardware(other_root, backing) &&
              !run.trip.RetainForHardware(kHardware, other_cpu->View()) &&
              !run.trip.RetainForHardware(kHardware, stale->View()));
    Check(state, "retention binds the private hardware lifetime exactly once",
          run.Retain() && !run.Retain());
}

void CheckPrivateVmcsBinding(TestState& state) {
    ProbeRun run;
    const bool prepared = run.Prepare() && run.trip.Begin(kRun, run.code, run.result);
    auto& fixture = run.Backing();
    const auto backing = fixture.View();
    const auto rejects = [&](u64 frame, const VmxProbeVmcsBacking* vmcs) {
        auto binding = kHardware;
        binding.vmcs_frame = frame;
        auto candidate = backing;
        candidate.vmcs = vmcs;
        const auto reads_before = fixture.read_calls;
        return !run.trip.RetainForHardware(binding, candidate) &&
               fixture.read_calls == reads_before;
    };
    const auto rejects_frame = [&](u64 frame) {
        const VmxProbeVmcsBacking candidate{frame, fixture.vmcs_observation, fixture.vmcs_page};
        return rejects(frame, &candidate);
    };
    Check(state, "retention rejects a guest or EPT frame used as the private VMCS",
          prepared && rejects_frame(backing.inventory.pages[0].backing_physical) &&
              rejects_frame(backing.frames.physical[0]));
    Check(state, "retention requires a registered VMCS frame matching the binding",
          rejects(kProbeVmcsFrame, nullptr) &&
              rejects(kProbeVmcsFrame + kEptPageSize, backing.vmcs) &&
              rejects_frame(0) && rejects_frame(kProbeVmcsFrame + 1U) &&
              rejects_frame(1ULL << fixture.vmcs_observation.address.physical_bits));

    auto& observation = fixture.vmcs_observation;
    ++observation.sample.generation;
    const bool stale_capture = rejects(kProbeVmcsFrame, backing.vmcs);
    --observation.sample.generation;
    --observation.address.physical_bits;
    const bool width_mismatch = rejects(kProbeVmcsFrame, backing.vmcs);
    ++observation.address.physical_bits;
    Check(state, "retention requires the VMCS capture to match the backing generation and width",
          stale_capture && width_mismatch);

    auto& page = fixture.vmcs_page;
    ++page.revision;
    const bool wrong_revision = rejects(kProbeVmcsFrame, backing.vmcs);
    --page.revision;
    ++page.abort_indicator;
    const bool aborted = rejects(kProbeVmcsFrame, backing.vmcs);
    --page.abort_indicator;
    page.data[0] = 1;
    const bool dirty = rejects(kProbeVmcsFrame, backing.vmcs);
    page.data[0] = 0;
    Check(state, "retention verifies the unexposed page before allowing a later retry",
          wrong_revision && aborted && dirty && run.Retain());

    // after retention the opaque bytes may be maintained by the processor
    page.data[0] = 1;
    const VmxProbeVmcsBacking same_page{kProbeVmcsFrame, observation, page};
    auto fresh_view = backing;
    fresh_view.vmcs = &same_page;
    const auto verified = run.trip.VerifyEntryBacking(kHardware, fresh_view);
    const auto launched = run.trip.AuthorizeEntry(kLaunchRequest, kTimer);
    run.WriteSlots(kRun.ticket, 0);
    const auto first = run.trip.Observe(kLaunchExit, fresh_view);
    Check(state, "equivalent VMCS descriptors do not require reading opaque VMCS bytes",
          verified == VmxProbeBackingStatus::Ready &&
              launched.action == VmxProbeRoundAction::Launch &&
              first.action == VmxProbeRoundAction::AwaitResume &&
              run.Authorize(kResumeRequest, kTimer).action == VmxProbeRoundAction::Resume);
}

void CheckHardwareCapabilityRetention(TestState& state) {
    const auto rejects = [](auto mutate) {
        ProbeRun run;
        if (!run.Prepare() || !run.trip.Begin(kRun, run.code, run.result)) return false;
        auto& fixture = run.Backing();
        const auto sample = fixture.vmcs_observation;
        mutate(fixture.vmcs_observation);
        const auto reads = fixture.read_calls;
        const bool rejected = !run.Retain() && fixture.read_calls == reads;
        fixture.vmcs_observation = sample;
        return rejected && run.Retain();
    };
    Check(state, "retention requires hardware NX even when the backing reports NX support",
          rejects([](auto& capture) { capture.address.nx = VmxProbeNxState::Unsupported; }));
    Check(state, "retention requires the CPU to support the isolated EPT profile",
          rejects([](auto& capture) { capture.sample.ept_vpid_cap &= ~kVmxEptVpidCapBasicEpt; }));
    Check(state, "retention requires single-context EPT invalidation for recovery",
          rejects([](auto& capture) {
              capture.sample.ept_vpid_cap &= ~kVmxEptVpidCapInveptSingleContext;
          }));
    Check(state, "retention requires firmware VMX authorization",
          rejects([](auto& capture) { capture.sample.feature_control = kVmxFeatureControlLock; }));
    Check(state, "retention rejects a mandatory control outside the isolated profile",
          rejects([](auto& capture) { capture.sample.secondary_controls.mandatory_one = kVmxSecondaryEnableVpid; }));
    Check(state, "retention requires a timer observation from the same capture",
          rejects([](auto& capture) { capture.timer = {}; }));
}

void CheckRequestedTimerGeneration(TestState& state) {
    ProbeRun run;
    auto request = kRun;
    --request.capability_generation;
    const bool prepared = run.Prepare() && run.trip.Begin(request, run.code, run.result);
    auto& fixture = run.Backing();
    const auto reads = fixture.read_calls;
    auto stale = kTimer;
    stale.generation = request.capability_generation;
    const bool retained = prepared && run.Retain();
    Check(state, "retention rejects a request for a prior timer capture before reading backing",
          prepared && stale.rate_shift == fixture.vmcs_observation.timer.rate_shift &&
              !retained && fixture.read_calls == reads);
    Check(state, "a prior timer capture with the same rate cannot authorize entry",
          prepared && Rejected(run.Authorize(kLaunchRequest, stale)));
    run.trip.Abort();
    Check(state, "rejecting a prior capture leaves trial pages releasable without hardware recovery",
          prepared && run.trip.TryReleasePages());
}

void CheckHardwareRecovery(TestState& state) {
    ProbeRun run;
    using Step = VmxProbeRecoveryStep;
    const bool retained = run.Prepare() && run.trip.Begin(kRun, run.code, run.result) &&
                          run.Retain();
    Check(state, "recovery cannot be acknowledged while entry is still available",
          retained && !run.trip.AcknowledgeRecovery(kHardware, 0, Step::HostQuiescent));
    run.trip.Abort();
    Check(state, "a retained trial without an exit remains pinned after cancellation",
          !run.trip.TryReleasePages() && Rejected(run.Authorize(kLaunchRequest, kTimer)) &&
              !run.trip.AcknowledgeRecovery(kHardware, 0, Step::EptInvalidated));
    auto wrong_cpu = kHardware;
    ++wrong_cpu.identity.logical_index;
    auto stale_mapping = kHardware;
    --stale_mapping.identity.generation;
    auto stale_sequence = kHardware;
    --stale_sequence.launch_sequence;
    Check(state, "recovery requires the original CPU, mapping generation and trial",
          !run.trip.AcknowledgeRecovery(wrong_cpu, 0, Step::HostQuiescent) &&
              !run.trip.AcknowledgeRecovery(stale_mapping, 0, Step::HostQuiescent) &&
              !run.trip.AcknowledgeRecovery(stale_sequence, 0, Step::HostQuiescent) &&
              run.trip.AcknowledgeRecovery(kHardware, 0, Step::HostQuiescent) &&
              !run.trip.AcknowledgeRecovery(kHardware, 0, Step::HostQuiescent) &&
              !run.trip.TryReleasePages());
    auto other_vmcs = kHardware;
    other_vmcs.vmcs_frame += kEptPageSize;
    auto other_eptp = kHardware;
    other_eptp.ept_pointer += kEptPageSize;
    Check(state, "clearing another VMCS or invalidating another EPTP cannot release this probe",
          !run.trip.AcknowledgeRecovery(other_vmcs, 0, Step::VmcsCleared) &&
              run.trip.AcknowledgeRecovery(kHardware, 0, Step::VmcsCleared) &&
              !run.trip.AcknowledgeRecovery(other_eptp, 0, Step::EptInvalidated) &&
              !run.trip.TryReleasePages());
    Check(state, "invalidation alone does not release pages while references may remain",
          run.trip.AcknowledgeRecovery(kHardware, 0, Step::EptInvalidated) &&
              !run.trip.TryReleasePages());
    Check(state, "complete recovery releases pages exactly once",
          run.trip.AcknowledgeRecovery(kHardware, 0, Step::ReferencesDrained) &&
              run.trip.TryReleasePages() && !run.trip.TryReleasePages() &&
              !run.trip.AcknowledgeRecovery(kHardware, 0, Step::ReferencesDrained));
}

bool ConfirmRecoveryForEntry(ProbeRun& run, u64 current_entry, u64 stale_entry) {
    using Step = VmxProbeRecoveryStep;
    const Step recovery[] = {
        Step::HostQuiescent, Step::VmcsCleared, Step::EptInvalidated, Step::ReferencesDrained};
    for (const auto step : recovery) {
        if (run.trip.TryReleasePages() ||
            run.trip.AcknowledgeRecovery(kHardware, stale_entry, step) ||
            !run.trip.AcknowledgeRecovery(kHardware, current_entry, step)) {
            return false;
        }
    }
    return run.trip.TryReleasePages() && !run.trip.TryReleasePages();
}

void CheckRetainedVmcsEntries(TestState& state) {
    for (const bool resuming : {false, true}) {
        auto run = std::make_unique<ProbeRun>();
        const bool prepared = resuming ? run->Start()
            : run->Prepare() && run->trip.Begin(kRun, run->code, run->result) && run->Retain();
        if (resuming) run->WriteSlots(kRun.ticket, 0);
        const bool ready = prepared && (!resuming ||
            run->Observe(kLaunchExit).action == VmxProbeRoundAction::AwaitResume);
        auto& fixture = run->Backing();
        auto view = fixture.View();
        const auto other_page = std::make_unique<VmxProbeVmcsPage>(fixture.vmcs_page);
        const VmxProbeVmcsBacking substituted{
            resuming ? kProbeVmcsFrame + kEptPageSize : kProbeVmcsFrame,
            fixture.vmcs_observation, resuming ? fixture.vmcs_page : *other_page};
        view.vmcs = &substituted;
        const auto reads = fixture.read_calls;
        const auto lookups = fixture.lookup_calls;
        const auto& entry = resuming ? kResumeRequest : kLaunchRequest;
        Check(state, resuming ? "resume entry rejects a different frame for the same VMCS object"
                               : "first entry rejects a different VMCS object at the same frame",
              ready && run->trip.VerifyEntryBacking(kHardware, view) != VmxProbeBackingStatus::Ready &&
                  fixture.read_calls == reads && fixture.lookup_calls == lookups &&
                  Rejected(run->trip.AuthorizeEntry(entry, kTimer)) &&
                  ConfirmRecoveryForEntry(*run, resuming ? kLaunchRequest.entry_sequence : 0,
                                          entry.entry_sequence));
    }
}

void CheckRetainedVmcsExits(TestState& state) {
    for (const bool resuming : {false, true}) {
        auto run = std::make_unique<ProbeRun>();
        const bool entered = resuming ? run->StartResume() : run->Start();
        run->WriteSlots(kRun.ticket, resuming ? ~kRun.ticket : 0);
        auto& fixture = run->Backing();
        auto view = fixture.View();
        const auto other_page = std::make_unique<VmxProbeVmcsPage>(fixture.vmcs_page);
        const VmxProbeVmcsBacking substituted{kProbeVmcsFrame, fixture.vmcs_observation, *other_page};
        view.vmcs = resuming ? &substituted : nullptr;
        const auto reads = fixture.read_calls;
        const auto lookups = fixture.lookup_calls;
        const auto& exit = resuming ? kResumeExit : kLaunchExit;
        Check(state, resuming ? "final exit rejects a replacement VMCS object before readback"
                               : "first exit rejects an omitted VMCS descriptor before lookup",
              entered && Rejected(run->trip.Observe(exit, view)) &&
                  fixture.read_calls == reads && fixture.lookup_calls == lookups &&
                  Rejected(run->Observe(exit)) &&
                  ConfirmRecoveryForEntry(*run, exit.entry_sequence,
                                          resuming ? kLaunchRequest.entry_sequence : 0));
    }
}

bool RejectsForeignExit(const VmxProbeRoundExit& foreign) {
    ProbeRun run;
    if (!run.Start()) return false;
    const bool resuming = foreign.entry == VmxProbeRoundEntry::Resume;
    if (resuming) {
        run.WriteSlots(kRun.ticket, 0);
        if (run.Observe(kLaunchExit).action != VmxProbeRoundAction::AwaitResume ||
            run.Authorize(kResumeRequest, kTimer).action != VmxProbeRoundAction::Resume) {
            return false;
        }
    }

    const VmxProbeRoundExit& expected = resuming ? kResumeExit : kLaunchExit;
    const u64 stale_entry = resuming ? kLaunchExit.entry_sequence : 0;
    auto foreign_binding = kHardware;
    foreign_binding.vmcs_frame = foreign.vmcs_frame;
    foreign_binding.ept_pointer = foreign.ept_pointer;
    run.WriteSlots(kRun.ticket, resuming ? ~kRun.ticket : 0);
    const auto reads = run.Backing().read_calls;
    return Rejected(run.Observe(foreign)) && run.Backing().read_calls == reads &&
           Rejected(run.Observe(expected)) &&
           Rejected(run.Authorize(kResumeRequest, kTimer)) &&
           !run.trip.AcknowledgeRecovery(foreign_binding, expected.entry_sequence,
                                         VmxProbeRecoveryStep::HostQuiescent) &&
           ConfirmRecoveryForEntry(run, expected.entry_sequence, stale_entry);
}

void CheckExitHardwareBinding(TestState& state) {
    auto launch = kLaunchExit;
    launch.vmcs_frame += kEptPageSize;
    Check(state, "the first exit cannot come from another VMCS frame",
          RejectsForeignExit(launch));
    launch = kLaunchExit;
    launch.ept_pointer += kEptPageSize;
    Check(state, "the first exit cannot come from another EPT pointer",
          RejectsForeignExit(launch));

    auto resume = kResumeExit;
    resume.vmcs_frame += kEptPageSize;
    Check(state, "the resumed exit cannot come from another VMCS frame",
          RejectsForeignExit(resume));
    resume = kResumeExit;
    resume.ept_pointer ^= 1ULL << 6U;
    Check(state, "the resumed exit must have the exact EPT pointer including attributes",
          RejectsForeignExit(resume));
    resume.vmcs_frame = 0;
    resume.ept_pointer = 0;
    Check(state, "valid marker and RIP values cannot replace missing exit hardware identity",
          RejectsForeignExit(resume));
}

void CheckChangedEntryMappings(TestState& state) {
    {
        auto storage = std::make_unique<ProbeRun>();
        auto& run = *storage;
        const bool retained = run.Prepare() && run.trip.Begin(kRun, run.code, run.result) &&
                              run.Retain();
        run.Backing().ept_copy.entries[3][2] ^= kEptPermissionWrite;
        Check(state, "launch rejects a changed resident EPT after retention",
              retained && run.trip.VerifyEntryBacking(kHardware, run.Backing().View()) ==
                              VmxProbeBackingStatus::EptRejected &&
                  Rejected(run.trip.AuthorizeEntry(kLaunchRequest, kTimer)) &&
                  ConfirmRecoveryForEntry(run, 0, kLaunchRequest.entry_sequence));
    }
    {
        auto storage = std::make_unique<ProbeRun>();
        auto& run = *storage;
        const bool launched = run.Start();
        run.WriteSlots(kRun.ticket, 0);
        const auto first = run.Observe(kLaunchExit);
        run.Backing().guest_copy.entries[3][3] ^= 1ULL << 1;
        Check(state, "resume rejects a changed resident guest page table",
              launched && first.action == VmxProbeRoundAction::AwaitResume &&
                  run.trip.VerifyEntryBacking(kHardware, run.Backing().View()) ==
                      VmxProbeBackingStatus::GuestRejected &&
                  Rejected(run.trip.AuthorizeEntry(kResumeRequest, kTimer)) &&
                  ConfirmRecoveryForEntry(run, kLaunchRequest.entry_sequence,
                                          kResumeRequest.entry_sequence));
    }
}

void CheckChangedEntryRegistration(TestState& state) {
    ProbeRun run;
    const bool retained = run.Prepare() && run.trip.Begin(kRun, run.code, run.result) &&
                          run.Retain();
    const auto view = run.Backing().View();
    auto alternate = view.inventory;
    alternate.pages[1].backing_physical = 0x400000;
    auto alternate_image = std::make_unique<VmxProbeEptImage>();
    EptpConfig eptp = {};
    const bool decoded = DecodeEptPointer(kHardware.ept_pointer, &eptp);
    eptp.generation = kRun.identity.generation;
    const bool rebuilt = decoded && BuildVmxProbeEptImage(alternate, kRun.identity, eptp,
        view.space.max_physical_address_bits, view.frames, *alternate_image);
    run.Backing().ept_copy = *alternate_image;
    const VmxProbeResidentBacking replacement{alternate, *alternate_image, view.frames,
        view.space, view.guest_tables, view.readback, view.lookup_payload, view.nx_supported, view.vmcs};
    VmxProbeRoundTrip fresh;
    Check(state, "the same EPTP cannot replace the retained registration with a consistent alternate",
          retained && rebuilt && fresh.Begin(kRun, run.code, run.result) &&
              fresh.CheckResidentBacking(replacement, kHardware.ept_pointer) ==
                  VmxProbeBackingStatus::Ready &&
              run.trip.VerifyEntryBacking(kHardware, replacement) == VmxProbeBackingStatus::EptRejected &&
              Rejected(run.trip.AuthorizeEntry(kLaunchRequest, kTimer)));
}

void CheckEntryVerificationSequence(TestState& state) {
    {
        auto storage = std::make_unique<ProbeRun>();
        auto& run = *storage;
        const bool launched = run.Start();
        run.WriteSlots(kRun.ticket, 0);
        const auto first = run.Observe(kLaunchExit);
        Check(state, "the launch verification cannot authorize another entry",
              launched && first.action == VmxProbeRoundAction::AwaitResume &&
                  Rejected(run.trip.AuthorizeEntry(kResumeRequest, kTimer)) &&
                  ConfirmRecoveryForEntry(run, kLaunchRequest.entry_sequence,
                                          kResumeRequest.entry_sequence));
    }
    {
        auto storage = std::make_unique<ProbeRun>();
        auto& run = *storage;
        const bool retained = run.Prepare() && run.trip.Begin(kRun, run.code, run.result) &&
                              run.Retain();
        auto& backing = run.Backing();
        const auto reads_before = backing.read_calls;
        const auto status = run.trip.VerifyEntryBacking(kHardware, backing.View());
        auto expired = kLaunchRequest;
        expired.now_tsc += backing.read_calls - reads_before;
        Check(state, "mapping readback that consumes the remaining budget cannot grant launch time",
              retained && status == VmxProbeBackingStatus::Ready &&
                  expired.now_tsc >= kRun.deadline_tsc &&
                  Rejected(run.trip.AuthorizeEntry(expired, kTimer)) &&
                  ConfirmRecoveryForEntry(run, 0, kLaunchRequest.entry_sequence));
    }
}

void CheckChangedResumePayload(TestState& state) {
    const auto rejects = [](u64 changed_offset) {
        ProbeRun run;
        if (!run.Start()) return false;
        run.WriteSlots(kRun.ticket, 0);
        if (run.Observe(kLaunchExit).action != VmxProbeRoundAction::AwaitResume) {
            return false;
        }
        run.code[changed_offset] ^= 1U;
        return Rejected(run.Authorize(kResumeRequest, kTimer)) &&
               ConfirmRecoveryForEntry(run, kLaunchRequest.entry_sequence,
                                       kResumeRequest.entry_sequence);
    };
    Check(state, "resume rejects a changed instruction on the retained code page",
          rejects(kResumeExit.entry_rip - kVmxProbeCodeGpa));
    Check(state, "resume rejects changed guard padding and keeps the first recovery identity",
          rejects(kVmxProbePayloadCodeBytes));
}

void CheckFirstExitReadback(TestState& state) {
    {
        auto storage = std::make_unique<ProbeRun>();
        auto& run = *storage;
        const bool launched = run.Start();
        run.WriteSlots(kRun.ticket, 0);
        auto other = std::make_unique<ProbeBackingFixture>(kRun.identity, run.code, run.result);
        auto other_view = other->View();
        other_view.vmcs = run.Backing().View().vmcs;
        const auto lookups_before = run.Backing().lookup_calls;
        const auto rejected = run.trip.Observe(kLaunchExit, other_view);
        Check(state, "the first exit rejects a substitute owner without looking up any payload",
              launched && Rejected(rejected) && other->read_calls == 0 && other->lookup_calls == 0 &&
                  run.Backing().lookup_calls == lookups_before && Rejected(run.Observe(kLaunchExit)) &&
                  ConfirmRecoveryForEntry(run, kLaunchRequest.entry_sequence,
                                          kResumeRequest.entry_sequence));
    }
    {
        auto storage = std::make_unique<ProbeRun>();
        auto& run = *storage;
        const bool launched = run.Start();
        run.WriteSlots(kRun.ticket, 0);
        run.Backing().result = &run.code;
        const auto rejected = run.Observe(kLaunchExit);
        Check(state, "the first exit rejects a changed result mapping despite the original marker",
              launched && Rejected(rejected) && Rejected(run.Authorize(kResumeRequest, kTimer)) &&
                  ConfirmRecoveryForEntry(run, kLaunchRequest.entry_sequence,
                                          kResumeRequest.entry_sequence));
    }
}

void CheckFinalExitBacking(TestState& state) {
    const auto rejects = [](auto mutate) {
        ProbeRun run;
        if (!run.StartResume()) return false;
        run.WriteSlots(kRun.ticket, ~kRun.ticket);
        mutate(run);
        return Rejected(run.Observe(kResumeExit)) && Rejected(run.Observe(kResumeExit)) &&
               Rejected(run.Authorize(kResumeRequest, kTimer)) &&
               ConfirmRecoveryForEntry(run, kResumeRequest.entry_sequence, kLaunchRequest.entry_sequence);
    };
    Check(state, "the final exit rejects changed code even if both markers match",
          rejects([](ProbeRun& run) { run.code[kVmxProbePayloadCodeBytes] ^= 1U; }));
    Check(state, "the final exit rejects changed EPT permissions even if both markers match",
          rejects([](ProbeRun& run) { run.Backing().ept_copy.entries[3][2] ^= kEptPermissionWrite; }));
    Check(state, "the final exit rejects a changed guest page table even if both markers match",
          rejects([](ProbeRun& run) { run.Backing().guest_copy.entries[3][3] ^= 1ULL << 1U; }));
}

void CheckFinalExitReadback(TestState& state) {
    {
        auto run = std::make_unique<ProbeRun>();
        const bool resumed = run->StartResume();
        run->WriteSlots(kRun.ticket, ~kRun.ticket);
        auto other = std::make_unique<ProbeBackingFixture>(kRun.identity, run->code, run->result);
        auto other_view = other->View();
        other_view.vmcs = run->Backing().View().vmcs;
        const auto before = run->Backing().read_calls;
        const auto rejected = run->trip.Observe(kResumeExit, other_view);
        Check(state, "final verification rejects a substitute readback owner before reading any page",
              resumed && Rejected(rejected) && other->read_calls == 0 &&
                  run->Backing().read_calls == before && Rejected(run->Observe(kResumeExit)) &&
                  ConfirmRecoveryForEntry(*run, kResumeRequest.entry_sequence,
                                          kLaunchRequest.entry_sequence));
    }
    {
        auto run = std::make_unique<ProbeRun>();
        const bool resumed = run->StartResume();
        auto& fixture = run->Backing();
        fixture.guest_copy.entries[3][3] |= (1ULL << 5U) | (1ULL << 6U);
        fixture.vmcs_page.data[0] = 1;
        run->WriteSlots(kRun.ticket, ~kRun.ticket);
        const auto before = fixture.read_calls;
        const auto verified = run->Observe(kResumeExit);
        Check(state, "final readback permits guest A/D changes without reading the retained VMCS",
              resumed && verified.action == VmxProbeRoundAction::Complete &&
                  HasNoEntryPermit(verified) && fixture.read_calls > before &&
                  Rejected(run->Observe(kResumeExit)) &&
                  ConfirmRecoveryForEntry(*run, kResumeRequest.entry_sequence,
                                          kLaunchRequest.entry_sequence));
    }
}

void CheckRecoveryAfterResume(TestState& state) {
    for (const bool complete : {false, true}) {
        ProbeRun run;
        const bool launched = run.Start();
        run.WriteSlots(kRun.ticket, 0);
        const bool observed = run.Observe(kLaunchExit).action == VmxProbeRoundAction::AwaitResume;
        const bool resumed =
            run.Authorize(kResumeRequest, kTimer).action == VmxProbeRoundAction::Resume;
        bool terminal = true;
        if (complete) {
            run.WriteSlots(kRun.ticket, ~kRun.ticket);
            terminal = run.Observe(kResumeExit).action == VmxProbeRoundAction::Complete;
        } else {
            run.trip.Abort();
        }
        Check(state, complete
              ? "normal completion requires recovery for the resumed entry"
              : "cancellation after resume rejects first-entry recovery receipts",
              launched && observed && resumed && terminal &&
                  ConfirmRecoveryForEntry(run, kResumeRequest.entry_sequence,
                                          kLaunchRequest.entry_sequence));
    }
}

void CheckRecoveryWithoutResumePermit(TestState& state) {
    ProbeRun run;
    const bool launched = run.Start();
    run.WriteSlots(kRun.ticket, 0);
    const bool observed = run.Observe(kLaunchExit).action == VmxProbeRoundAction::AwaitResume;
    auto expired_resume = kResumeRequest;
    expired_resume.now_tsc = kRun.deadline_tsc;
    Check(state, "a rejected resume keeps the launch entry as the recovery binding",
          launched && observed && Rejected(run.Authorize(expired_resume, kTimer)) &&
              ConfirmRecoveryForEntry(run, kLaunchRequest.entry_sequence,
                                      kResumeRequest.entry_sequence));
}

void CheckRecoveryWithoutLaunchPermit(TestState& state) {
    ProbeRun run;
    const bool retained = run.Prepare() && run.trip.Begin(kRun, run.code, run.result) &&
                          run.Retain();
    run.trip.Abort();
    Check(state, "retained pages without an entry permit still require recovery for sequence zero",
          retained && ConfirmRecoveryForEntry(run, 0, kLaunchRequest.entry_sequence));
}

}  // namespace

void RunVmxProbeRoundTripContract(TestState& state) {
    CheckSoftwareProbeBacking(state);
    CheckRoundTrip(state);
    CheckUnboundHardwareEntry(state);
    CheckUnauthorizedLaunchExit(state);
    CheckUnauthorizedResumeExit(state);
    CheckBeginRejections(state);
    CheckLaunchRejections(state);
    CheckResumeRejections(state);
    CheckResumeAuthorizationRejections(state);
    CheckLaunchAuthorizationRejections(state);
    CheckResumeBudgetExhaustion(state);
    CheckResumeTimerRateChange(state);
    CheckRoundTripAbort(state);
    CheckReleaseWithoutPreparedPages(state);
    CheckUnpublishedPageRelease(state);
    CheckChangedLaunchPayload(state);
    CheckResidentPayloadBinding(state);
    CheckResidentPagingBinding(state);
    CheckHardwareBinding(state);
    CheckPrivateVmcsBinding(state);
    CheckHardwareCapabilityRetention(state);
    CheckRequestedTimerGeneration(state);
    CheckHardwareRecovery(state);
    CheckRetainedVmcsEntries(state);
    CheckRetainedVmcsExits(state);
    CheckExitHardwareBinding(state);
    CheckChangedEntryMappings(state);
    CheckChangedEntryRegistration(state);
    CheckEntryVerificationSequence(state);
    CheckChangedResumePayload(state);
    CheckFirstExitReadback(state);
    CheckFinalExitBacking(state);
    CheckFinalExitReadback(state);
    CheckRecoveryAfterResume(state);
    CheckRecoveryWithoutResumePermit(state);
    CheckRecoveryWithoutLaunchPermit(state);
}

}  // namespace knhv_tests
