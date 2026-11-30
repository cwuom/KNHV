#include "test_support.h"
#include "native_nmi_injection_fixture.h"
#include "knhv_native_reflection.h"

#include <algorithm>

namespace knhv_tests {
namespace {
using namespace knhv;
using nmi_injection_tests::InjectionFixture;

bool PreservedTimer(const InjectionFixture& fixture, u32 expected) {
    return fixture.fields.at(kNativeNmiTimerField) == expected &&
        (fixture.fields.at(kVmcsFieldPinControls) & kNativeNmiTimer) != 0 &&
        std::find(fixture.writes.begin(), fixture.writes.end(), kNativeNmiTimerField) == fixture.writes.end() &&
        std::find(fixture.writes.begin(), fixture.writes.end(), kVmcsFieldPinControls) == fixture.writes.end();
}

void CheckTimerMtfInjection(TestState& test) {
    for (const u32 remaining : {0U, 1U, 0xFFFFFFFFU}) {
        for (const u32 event : {0U, 0x80000306U}) {
            InjectionFixture f;
            bool ready = f.BeginTimer(remaining, event);
            const bool boundary = ready && IsNativeNmiWakeSource(f.Wake(), f.physical);
            ready = ready && f.Publish();
            Check(test, "an L1 timer MTF boundary publishes a proven N0 injection without touching the timer or pin",
                ready && boundary && f.physical.raw_reason == 37 && f.claims == 1 && f.pending == 0 &&
                f.injection.phase == NativeNmiInjectionPhase::Armed && f.kick.phase == NativeNmiKickPhase::Idle &&
                f.kick.mtf_fence == 0 && f.kick.displaced_event == 0 &&
                f.kick.remaining_timer == remaining && f.kick.timer_capture == 1 && PreservedTimer(f, remaining),
                std::to_string(remaining) + ":" + std::to_string(event));
            ready = ready && f.AckFenceCpp() && f.kick.phase == NativeNmiKickPhase::MtfAckArmed &&
                CanDeferNativeNmiHostConfirmation(f.kick, f.binding, f.entry);
            f.Exit(37, 2);
            ready = ready && ObserveNativeNmiInjection(f, f.injection, f.binding, f.physical, 2) == NativeNmiInjectionResult::Delivered &&
                ObserveNativeNmiKick(f, f.kick, f.binding, f.physical, 2) == NativeNmiKickResult::Continue;
            const bool ack = ready && f.kick.phase == NativeNmiKickPhase::AckBoundary;
            ready = ready && f.Build() && f.Commit() && f.Complete();
            Check(test, "an L1 timer ACK MTF boundary confirms the old NMI and preserves the hardware remaining count",
                ready && ack && f.physical.raw_reason == 37 && f.claims == 1 && f.pending == 0 &&
                f.injection.phase == NativeNmiInjectionPhase::Idle && f.injection.origin_capture == 0 &&
                f.kick.phase == NativeNmiKickPhase::Idle && f.kick.step_capture == 0 && f.kick.mtf_fence == 0 &&
                f.kick.displaced_event == 0 && f.kick.remaining_timer == remaining &&
                f.kick.timer_capture == 2 && PreservedTimer(f, remaining),
                std::to_string(remaining) + ":" + std::to_string(event));
        }
    }
}

void CheckTimerBoundaryPriority(TestState& test) {
    for (const u32 event : {0U, 0x80000306U}) {
        InjectionFixture f;
        bool ready = f.Timer(1);
        f.fields[kVmcsFieldVmentryIntrInfo] = event;
        ready = ready && PrepareNativeNmiKick(f, f.kick, f.binding) == NativeNmiKickResult::Armed;
        f.fields[kNativeNmiTimerField] = 0;
        f.Exit(52, 1);
        Check(test, "natural L1 timer expiry before the private MTF boundary remains an L1 exit without claiming NMI",
            ready && ObserveNativeNmiKick(f, f.kick, f.binding, f.physical, 1) == NativeNmiKickResult::Idle &&
            f.kick.phase == NativeNmiKickPhase::Idle && !IsNativeNmiWakeSource(f.Wake(), f.physical) &&
            f.physical.raw_reason == 52 && f.pending == 1 && f.claims == 0 && PreservedTimer(f, 0));
    }
    for (const bool pending_mtf : {false, true}) {
        InjectionFixture f;
        bool ready = f.Timer(1);
        if (pending_mtf) f.fields[kVmcsFieldVmentryIntrInfo] = 0x80000700U;
        else {
            f.fields[kVmcsFieldPrimaryControls] |= kNativeNmiMonitorTrap;
            ready = ready && ConfigureNativeNmiStep(f.kick, f.binding,
                static_cast<u32>(f.fields[kVmcsFieldPrimaryControls]), 0xFFFFFFFF00000000ULL);
        }
        ready = ready && PrepareNativeNmiKick(f, f.kick, f.binding) == NativeNmiKickResult::Deferred;
        f.Exit(37, 1);
        Check(test, "an L1 requested control or pending MTF keeps its own exit without authorizing a private NMI wake",
            ready && ObserveNativeNmiKick(f, f.kick, f.binding, f.physical, 1) == NativeNmiKickResult::Idle &&
            !IsNativeNmiWakeSource(f.Wake(), f.physical) && !f.Build() && f.pending == 1 && f.claims == 0 &&
            ClassifyNativeReflectionExit(f.physical, f.initial, nullptr, 0, 0) == NativeReflectionOwner::L1);
    }
    InjectionFixture ack;
    ack.late_pending = true;
    bool ready = ack.BeginTimer(1) && ack.Publish() && ack.AckFenceCpp();
    ack.fields[kNativeNmiTimerField] = 0;
    ack.Exit(52, 2);
    Check(test, "natural L1 timer expiry confirms an old injection while preserving a new pending NMI and its L1 exit",
        ready && ObserveNativeNmiInjection(ack, ack.injection, ack.binding, ack.physical, 2) == NativeNmiInjectionResult::Delivered &&
        ObserveNativeNmiKick(ack, ack.kick, ack.binding, ack.physical, 2) == NativeNmiKickResult::Idle &&
        ack.injection.phase == NativeNmiInjectionPhase::Idle && ack.injection.origin_capture == 0 &&
        ack.kick.phase == NativeNmiKickPhase::Idle && !IsNativeNmiWakeSource(ack.Wake(), ack.physical) &&
        ack.physical.raw_reason == 52 && ack.pending == 1 && ack.claims == 1 && PreservedTimer(ack, 0) &&
        ClassifyNativeReflectionExit(ack.physical, ack.initial, nullptr, 0, 0) == NativeReflectionOwner::L1);
    InjectionFixture unowned;
    const bool configured = unowned.Timer(1);
    unowned.Exit(37, 1);
    Check(test, "an unowned L1 MTF exit cannot authorize private N0 continuation",
        configured && !unowned.Build() && !IsNativeNmiWakeSource(unowned.Wake(), unowned.physical));
    InjectionFixture failed;
    const bool armed = failed.Timer(1) &&
        PrepareNativeNmiKick(failed, failed.kick, failed.binding) == NativeNmiKickResult::Armed;
    const u64 original = failed.fields[kVmcsFieldVmentryIntrInfo];
    failed.Exit(0x80000021U, 1);
    Check(test, "a failed L1 timer entry retains ENTRY valid and cannot prove an NMI wake boundary",
        armed && failed.fields[kVmcsFieldVmentryIntrInfo] == original &&
        !IsNativeNmiWakeSource(failed.Wake(), failed.physical) && failed.pending == 1 && failed.claims == 0);
}

void CheckTimerSourceFailures(TestState& test) {
    for (u32 fault = 0; fault < 3; ++fault) {
        InjectionFixture f;
        const bool ready = f.BeginTimer(1);
        if (fault == 0) f.kick.timer_capture = 0;
        if (fault == 1) ++f.kick.remaining_timer;
        if (fault == 2) {
            for (u32 index = 0; index < f.physical.guest.count; ++index)
                if (f.physical.guest.fields[index].field == kNativeNmiTimerField)
                    f.physical.guest.fields[index].value = 0x100000001ULL;
        }
        Check(test, "an MTF NMI wake rejects stale mismatched or wide timer evidence without claiming the saved event",
            ready && !IsNativeNmiWakeSource(f.Wake(), f.physical) && !f.Reserve() && f.pending == 1 && f.claims == 0,
            std::to_string(fault));
    }
}

void CheckTimerCommitReceipts(TestState& test) {
    for (const bool ack : {false, true}) {
        for (u32 fault = 0; fault < 6; ++fault) {
            InjectionFixture f;
            bool ready = f.BeginTimer(1);
            if (ack) {
                ready = ready && f.Publish() && f.AckFenceCpp();
                f.Exit(37, 2);
                ready = ready && ObserveNativeNmiInjection(f, f.injection, f.binding, f.physical, 2) == NativeNmiInjectionResult::Delivered &&
                    ObserveNativeNmiKick(f, f.kick, f.binding, f.physical, 2) == NativeNmiKickResult::Continue;
            } else ready = ready && f.Reserve();
            ready = ready && f.Build();
            if (fault == 0) ++f.kick.binding.sequence;
            if (fault == 1) f.kick.step_capture = 0;
            if (fault == 2) f.kick.timer_capture = 0;
            if (fault == 3) ++f.live_serial;
            if (fault == 4) f.kick.phase = NativeNmiKickPhase::Idle;
            if (fault == 5) {
                if (ack) f.physical.guest.Put(kNativeNmiTimerField, 0);
                else f.injection.origin_capture = 0;
            }
            f.ResetIo();
            Check(test, "an MTF injection or ACK plan cannot commit after its owned source or receipt changes",
                ready && !f.Commit() && f.owner.quarantined && !f.commit.finished && f.writes.empty() && f.claims == 1,
                std::to_string(ack) + ":" + std::to_string(fault));
        }
    }
    InjectionFixture stale;
    const bool ready = stale.BeginTimer(1) && stale.Reserve() && stale.Build() && stale.Commit();
    stale.commit.step_serial = 0;
    Check(test, "an MTF NMI injection cannot arm from a continuation receipt for another capture",
        ready && !stale.Mark() && stale.injection.origin_capture == 1 && !stale.Release());
}

void CheckN0Wake(TestState& test) {
    for (u32 mode = 0; mode < 3; ++mode) {
        InjectionFixture f;
        if (mode == 1) f.fields[kVmcsFieldGuestInterruptibilityInfo] = 1;
        if (mode == 2) f.fields[kVmcsFieldGuestInterruptibilityInfo] = 8;
        Check(test, "N0 saved NMI obtains a timer boundary or waits for a real unblocking instruction without changing L1 pin",
            PrepareNativeNmiKick(f, f.kick, f.binding) == NativeNmiKickResult::Armed &&
            f.kick.phase == (mode == 0 ? NativeNmiKickPhase::Armed : NativeNmiKickPhase::Stepping) &&
            f.kick.virtual_pin == 0x16 && f.pending == 1 && f.claims == 0);
    }
}

void CheckInjectionCycle(TestState& test) {
    for (u32 scenario = 0; scenario < 4; ++scenario) {
        InjectionFixture f;
        f.late_pending = scenario == 1;
        f.fields[kVmcsFieldGuestActivityState] = scenario >= 2 ? scenario - 1 : 0;
        bool ready = f.Begin() && IsNativeNmiWakeSource(f.Wake(), f.physical) && f.Reserve() && f.Build();
        u64 guest_rip = 0, plan_rip = 0, entry = 0, value = 0;
        bool injection_context = f.plan.context.count == f.physical.guest.count;
        for (u32 index = 0; index < f.physical.guest.count; ++index) {
            const auto& field = f.physical.guest.fields[index];
            u64 actual = 0;
            const auto expected = field.field == kVmcsFieldGuestInterruptibilityInfo ? field.value | 8U : field.value;
            injection_context &= f.plan.context.Get(field.field, actual) && actual == expected;
        }
        const auto generation = f.model.cpu.generation;
        Check(test, "N0 injection holds the event and writes real blocking before the final ENTRY.NMI without retiring",
            ready && injection_context && f.injection.phase == NativeNmiInjectionPhase::Claimed && f.claims == 1 && f.kick.claimed_capture == 0 &&
            f.plan.writes.count == 5 && f.plan.writes.fields[f.plan.writes.count - 1].field == kVmcsFieldVmentryIntrInfo &&
            f.plan.writes.Get(kVmcsFieldVmentryIntrInfo, entry) && entry == 0x80000202U &&
            f.plan.context.Get(kVmcsFieldGuestInterruptibilityInfo, value) && value == 8 &&
            f.physical.guest.Get(kVmcsFieldGuestRip, guest_rip) && f.plan.context.Get(kVmcsFieldGuestRip, plan_rip) && guest_rip == plan_rip &&
            !f.plan.writes.Get(kVmcsFieldGuestRip, value) && !f.Release());
        f.writes.clear();
        ready = ready && f.Commit() && f.Mark() && f.Complete();
        Check(test, "the real Continue publish arms an independent injection receipt and leaves new pending untouched",
            ready && f.commit.finished && f.commit.step_serial == 1 && f.entry.action == NativeVmEntryAction::Resume02 &&
            f.injection.phase == NativeNmiInjectionPhase::Armed && f.kick.phase == NativeNmiKickPhase::Idle &&
            f.writes.back() == kVmcsFieldVmentryIntrInfo && f.pending == (scenario == 1 ? 1U : 0U) && f.claims == 1);
        ready = ready && f.AckFence() && CanDeferNativeNmiHostConfirmation(f.kick, f.binding, f.entry);
        Check(test, "the ACK fence is armed with pending zero or one while real NMI blocking is still set",
            ready && f.kick.phase == NativeNmiKickPhase::AckArmed && f.fields[kVmcsFieldPinControls] == 0x56 &&
            f.fields[kVmcsFieldGuestInterruptibilityInfo] == 8 && f.claims == 1 && !f.Release());
        f.fields[kVmcsFieldGuestRip] = 0x8100 + scenario * 0x100;
        f.fields[kVmcsFieldGuestRsp] = 0x9F00;
        f.fields[kVmcsFieldGuestRflags] = 0x202;
        f.Exit(52, 2);
        ready = ready && ObserveNativeNmiInjection(f, f.injection, f.binding, f.physical, 2) == NativeNmiInjectionResult::Delivered &&
            ObserveNativeNmiKick(f, f.kick, f.binding, f.physical, 2) == NativeNmiKickResult::Continue;
        const auto ack_capture = f.physical;
        ready = ready && f.Build() && f.Commit() && f.Complete();
        u64 block = 0, info = ~u64{0}, handler_rip = 0, handler_rsp = 0, handler_flags = 0;
        bool ack_context = f.context.count == ack_capture.guest.count;
        for (u32 index = 0; index < ack_capture.guest.count; ++index) {
            const auto& field = ack_capture.guest.fields[index];
            u64 actual = 0, written = 0;
            ack_context &= f.context.Get(field.field, actual) && actual == field.value && !f.plan.writes.Get(field.field, written);
        }
        Check(test, "normal ACK clears only the old attempt and resumes the exact captured guest without another injection",
            ready && ack_context && f.injection.phase == NativeNmiInjectionPhase::Idle && f.injection.origin_capture == 0 &&
            f.injection.last_capture == 2 && f.kick.phase == NativeNmiKickPhase::Idle && f.kick.step_capture == 0 &&
            f.pending == (scenario == 1 ? 1U : 0U) && f.claims == 1 && f.fields[kVmcsFieldPinControls] == 0x16 &&
            f.context.Get(kVmcsFieldGuestInterruptibilityInfo, block) && block == 8 &&
            f.context.Get(kVmcsFieldGuestRip, handler_rip) && handler_rip == 0x8100 + scenario * 0x100 &&
            f.context.Get(kVmcsFieldGuestRsp, handler_rsp) && handler_rsp == 0x9F00 &&
            f.context.Get(kVmcsFieldGuestRflags, handler_flags) && handler_flags == 0x202 &&
            f.plan.writes.Get(kVmcsFieldVmentryIntrInfo, info) && info == 0 && f.physical.raw_reason == ack_capture.raw_reason &&
            f.model.cpu.generation == generation && ValidatePreparedNestedEntry(f.owner, f.ticket));
        if (scenario == 1) {
            const bool waits = PrepareNativeNmiKick(f, f.kick, f.binding) == NativeNmiKickResult::Armed &&
                f.kick.phase == NativeNmiKickPhase::Stepping;
            f.fields[kVmcsFieldGuestInterruptibilityInfo] = 0;
            f.Exit(37, 3);
            const bool unblocked = ObserveNativeNmiKick(f, f.kick, f.binding, f.physical, 3) == NativeNmiKickResult::Continue &&
                f.Build() && f.Commit() && f.Complete();
            Check(test, "a newly pending N0 event waits for captured real unblocking before its next timer boundary",
                ready && waits && unblocked && f.pending == 1 && f.claims == 1 &&
                PrepareNativeNmiKick(f, f.kick, f.binding) == NativeNmiKickResult::Armed && f.kick.phase == NativeNmiKickPhase::Armed);
        }
    }
}

void CheckEntryAndExitPriority(TestState& test) {
    InjectionFixture original;
    original.fields[kVmcsFieldVmentryIntrInfo] = 0x80000306;
    bool ready = PrepareNativeNmiKick(original, original.kick, original.binding) == NativeNmiKickResult::Armed;
    auto hw = original.Hardware();
    ready = ready && HvTestNestedNmiArm(&original.entry, original.current, original.binding.frame, &hw);
    Check(test, "a saved N0 event cannot overwrite an original L1 entry event before hardware handles it",
        ready && hw.entry_event == 0x80000306 && original.injection.phase == NativeNmiInjectionPhase::Idle && original.claims == 0);
    original.Apply(hw); original.fields[kVmcsFieldGuestRip] = 0x7123; original.Exit(52, 1);
    ready = ready && ObserveNativeNmiKick(original, original.kick, original.binding, original.physical, 1) == NativeNmiKickResult::Continue &&
        original.Publish();
    u64 rip = 0;
    Check(test, "N0 injects at the captured post-event guest state rather than the old L1 entry RIP",
        ready && original.context.Get(kVmcsFieldGuestRip, rip) && rip == 0x7123 && original.physical.raw_reason == 52);
    InjectionFixture debug;
    debug.fields[kVmcsFieldGuestPendingDebugExceptions] = 0x4000;
    ready = PrepareNativeNmiKick(debug, debug.kick, debug.binding) == NativeNmiKickResult::Armed;
    debug.Exit(0, 1, 0x80000301);
    Check(test, "an intercepted pending debug exception keeps its own exit and saved NMI is not claimed",
        ready && ObserveNativeNmiKick(debug, debug.kick, debug.binding, debug.physical, 1) == NativeNmiKickResult::Idle &&
        debug.claims == 0 && debug.pending == 1 && debug.physical.raw_reason == 0);
    for (u32 reason : {10U, 37U, 0U}) {
        InjectionFixture f;
        f.late_pending = true;
        if (reason == 37) {
            f.fields[kVmcsFieldPrimaryControls] = 0x1C000000;
            ConfigureNativeNmiStep(f.kick, f.binding, 0x1C000000, 0xFFFFFFFF00000000ULL);
        }
        ready = f.Begin() && f.Publish() && f.AckFence();
        f.Exit(reason, 2, reason == 0 ? 0x80000B0D : 0);
        Check(test, "an unrelated normal capture confirms delivery while preserving its original L1 exit",
            ready && ObserveNativeNmiInjection(f, f.injection, f.binding, f.physical, 2) == NativeNmiInjectionResult::Delivered &&
            ObserveNativeNmiKick(f, f.kick, f.binding, f.physical, 2) == NativeNmiKickResult::Idle &&
            f.physical.raw_reason == reason && f.injection.origin_capture == 0 && f.pending == 1 && f.claims == 1 &&
            !IsNativeNmiWakeSource(f.Wake(), f.physical));
    }
}

void CheckCoreFailures(TestState& test) {
    std::array<u32, 6> totals{};
    for (u32 stage = 0; stage < totals.size(); ++stage) {
        InjectionFixture f;
        bool ready = f.Begin();
        if (stage >= 1) ready = ready && f.Reserve() && f.Build();
        if (stage >= 2) ready = ready && f.Commit();
        if (stage >= 3) ready = ready && f.Mark();
        if (stage >= 4) ready = ready && f.Complete();
        if (stage >= 5) { ready = ready && f.AckFence(); f.Exit(52, 2); }
        f.ResetIo();
        if (stage == 0) ready = ready && f.Reserve();
        if (stage == 1) ready = ready && f.Commit();
        if (stage == 2) ready = ready && f.Mark();
        if (stage == 3) ready = ready && f.Complete();
        if (stage == 4) ready = ready && PrepareNativeNmiAckFence(f, f.kick, f.Injection()) == NativeNmiKickResult::Armed;
        if (stage == 5) ready = ready && ObserveNativeNmiInjection(f, f.injection, f.binding, f.physical, 2) == NativeNmiInjectionResult::Delivered;
        Check(test, "each normal injection and ACK stage establishes a real baseline before fault injection", ready && f.calls != 0);
        totals[stage] = f.calls;
    }
    for (u32 stage = 0; stage < totals.size(); ++stage) for (u32 call = 1; call <= totals[stage]; ++call) {
        InjectionFixture f;
        bool ready = f.Begin();
        if (stage >= 1) ready = ready && f.Reserve() && f.Build();
        if (stage >= 2) ready = ready && f.Commit();
        if (stage >= 3) ready = ready && f.Mark();
        if (stage >= 4) ready = ready && f.Complete();
        if (stage >= 5) { ready = ready && f.AckFence(); f.Exit(52, 2); }
        f.ResetIo(call);
        bool result = false;
        if (stage == 0) result = f.Reserve();
        if (stage == 1) result = f.Commit();
        if (stage == 2) result = f.Mark();
        if (stage == 3) result = f.Complete();
        if (stage == 4) result = PrepareNativeNmiAckFence(f, f.kick, f.Injection()) == NativeNmiKickResult::Armed;
        if (stage == 5) result = ObserveNativeNmiInjection(f, f.injection, f.binding, f.physical, 2) == NativeNmiInjectionResult::Delivered;
        Check(test, "every claim publish mark receipt ACK-arm and ACK-observe failure prevents unsafe release",
            ready && !result && !f.Release() && (f.pending == 1 || f.injection.origin_capture != 0),
            std::to_string(stage) + ":" + std::to_string(call));
    }
}

void CheckInvalidReceipts(TestState& test) {
    for (u32 fault = 0; fault < 13; ++fault) {
        InjectionFixture f;
        bool ready = f.Begin() && f.Publish() && f.AckFence();
        f.Exit(fault == 0 ? 0x80000021U : fault == 1 ? 2U : fault == 2 ? 0U : 52U, 2, fault == 2 ? 0x80000B08U : 0U);
        if (fault == 3) f.physical.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0x80000202);
        if (fault == 4) f.fields[kVmcsFieldVmentryIntrInfo] = 0x80000202;
        if (fault == 5) f.current = f.binding.vmcs01;
        if (fault == 6) ++f.binding.sequence;
        if (fault == 7) ++f.injection.binding.epoch;
        if (fault == 8) ++f.injection.binding.model_generation;
        if (fault == 9) f.physical.guest.count = 0;
        if (fault == 10) f.physical.metadata.Put(kVmcsFieldExitReason, 10);
        if (fault == 11) f.injection.reserved[1] = 1;
        const auto result = ObserveNativeNmiInjection(f, f.injection, f.binding, f.physical, fault == 12 ? 1 : 2);
        Check(test, "bit31 failure vectoring malformed captures and stale receipts cannot confirm the injected NMI",
            ready && result == (fault == 0 ? NativeNmiInjectionResult::Incomplete : NativeNmiInjectionResult::Failed) &&
            f.injection.origin_capture == 1 && !f.Release(), std::to_string(fault));
    }
    InjectionFixture old;
    bool ready = old.Begin() && old.Reserve() && old.Build();
    old.commit.finished = true; old.commit.step_serial = 0;
    ResumeNativeVmEntryControl(old.entry, old.current, old.binding.sequence, true);
    old.fields[kVmcsFieldVmentryIntrInfo] = 0x80000202;
    old.fields[kVmcsFieldGuestInterruptibilityInfo] = 8;
    Check(test, "a previous continuation success cannot arm this injection receipt",
        ready && !old.Mark() && old.injection.origin_capture == 1 && !old.Release());
}
}  // namespace
void RunNativeNmiInjectionContract(TestState& test) {
    CheckTimerMtfInjection(test); CheckTimerBoundaryPriority(test); CheckTimerSourceFailures(test); CheckTimerCommitReceipts(test);
    CheckN0Wake(test); CheckInjectionCycle(test); CheckEntryAndExitPriority(test); CheckCoreFailures(test); CheckInvalidReceipts(test);
}
}  // namespace knhv_tests
