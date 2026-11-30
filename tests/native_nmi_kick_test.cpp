#include "test_support.h"
#include "knhv_native_nmi_kick.h"
#include "knhv_native_reflection_commit.h"
#include "nested_test_fixture.h"
#include "native_nmi_kick_asm_fixture.h"
#include <array>
#include <map>
#include <vector>

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kPinCaps = (0x7EULL << 32) | 0x16U;
constexpr u64 kExitCaps = 0xFFFFFFFF00000000ULL;
struct Fixture {
    alignas(4096) std::array<u8, kNativeHostIdtBytes> idt{};
    NativeRootNmiControl& capture;
    NativeNmiKick& state;
    NativeNmiKickBinding binding;
    NativeVmexitCapture physical{}, projected{};
    std::map<u32, u64> fields;
    std::vector<u32> reads, writes;
    volatile u64& pending;
    u64 current = 0x3000;
    u64 source_serial = 1;
    u32 calls = 0, fault_at = 0, claims = 0;
    bool late = false, completed = true;
    u32 mutate_reflection = 0;
    bool switch_on_event = false;
    Fixture() : capture(*new (idt.data() + kNativeRootNmiOffset) NativeRootNmiControl{}),
        state(*new (idt.data() + kNativeNmiKickOffset) NativeNmiKick{}),
        binding{0x8000, reinterpret_cast<u64>(idt.data()), 0x4000, 0x2000, 0x3000, 7, 11, 13, 3, 17}, pending(capture.pending) {
        InitializeNativeRootNmiControl(capture, binding.owner, binding.idt, binding.cpu);
        pending = 1;
        InitializeNativeNmiKick(state, binding);
        ConfigureNativeNmiKick(state, binding, 0x1E, 0x3FFFF, kPinCaps, kExitCaps);
        fields = {{kVmcsFieldPinControls, 0x1E}, {kVmcsFieldExitControls, 0x3FFFF},
            {kVmcsFieldGuestInterruptibilityInfo, 0}, {kVmcsFieldGuestActivityState, 0},
            {kNativeNmiTimerField, 99}, {kVmcsFieldExitReason, 10},
            {kVmcsFieldVmExitIdtVectoringInfo, 0}, {kVmcsFieldVmExitIntrInfo, 0}};
        Capture(52);
    }
    bool Touch() { return ++calls != fault_at; }
    bool Identity() { return Touch(); }
    bool ReflectionComplete(u64 sequence, u64 serial) {
        if (mutate_reflection == 1) state.phase = NativeNmiKickPhase::Failed;
        if (mutate_reflection == 2) ++state.claimed_capture;
        return Touch() && completed && sequence == binding.sequence && serial == source_serial;
    }
    u64 Pending() const { return pending; }
    u64 Claim() {
        ++claims;
        if (!Touch()) return 0;
        const auto prior = pending;
        pending = late ? 1 : 0;
        return prior;
    }
    bool ReadCurrent(u64& value) { value = current; return Touch(); }
    bool Read(u32 field, u64& value) {
        reads.push_back(field);
        value = fields[field];
        if (switch_on_event && field == kVmcsFieldVmExitIntrInfo) current = binding.vmcs02;
        return Touch();
    }
    bool Write(u32 field, u64 value) {
        writes.push_back(field);
        if (!Touch()) return false;
        fields[field] = value;
        return true;
    }
    void Capture(u32 reason) {
        physical = {};
        physical.status = NativeVmexitStatus::Success;
        physical.raw_reason = reason;
        physical.entry_failure = (reason & (1U << 31)) != 0;
        physical.metadata.Put(kVmcsFieldExitReason, reason);
        if (physical.entry_failure) return;
        fields[kVmcsFieldVmentryIntrInfo] &= ~(1ULL << 31);
        physical.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0);
        physical.metadata.Put(kVmcsFieldVmExitIntrInfo, reason == 0 ? 0x80000202U : 0);
        physical.guest.Put(kVmcsFieldGuestInterruptibilityInfo, fields[kVmcsFieldGuestInterruptibilityInfo]);
        physical.guest.Put(kVmcsFieldGuestActivityState, fields[kVmcsFieldGuestActivityState]);
        physical.guest.Put(kVmcsFieldGuestRip, 0x1122334455667788ULL);
        physical.guest.Put(kVmcsFieldGuestRflags, 0x10202);
        physical.guest.Put(kVmcsFieldGuestPendingDebugExceptions, 0);
        if (state.timer_mode == 1) physical.guest.Put(kNativeNmiTimerField, fields[kNativeNmiTimerField]);
    }
    void ResetIo(u32 fault = 0) { calls = 0; fault_at = fault; reads.clear(); writes.clear(); }
    NativeNmiKickResult Prepare() { return PrepareNativeNmiKick(*this, state, binding); }
    NativeNmiKickResult Observe(u64 serial = 1) { return ObserveNativeNmiKick(*this, state, binding, physical, serial); }
    bool Project(u64 serial = 1) { return BuildNativeNmiKickReflection(state, binding, physical, serial, projected); }
    bool Release() const { return CanReleaseNativeNmiKick(state, binding); }
    bool Timer(bool intercept = true) {
        const u32 pin = 0x56U | (intercept ? 8U : 0U);
        fields[kVmcsFieldPinControls] = pin;
        fields[kVmcsFieldExitControls] = 0x43FFFF;
        fields[kVmcsFieldPrimaryControls] = 0x14000000;
        fields[kVmcsFieldVmentryIntrInfo] = 0;
        return ConfigureNativeNmiKick(state, binding, pin, 0x43FFFF, kPinCaps, kExitCaps, 0x3FFFF) &&
            ConfigureNativeNmiStep(state, binding, 0x14000000, kExitCaps);
    }
};
void CheckEntry(TestState& test) {
    Fixture f;
    Check(test, "nested NMI kick binds timer0 to the current02 without consuming pending or changing exit controls",
        f.Prepare() == NativeNmiKickResult::Armed && f.pending == 1 && f.claims == 0 && !f.Release() &&
        f.fields[kNativeNmiTimerField] == 0 && f.fields[kVmcsFieldPinControls] == 0x5E &&
        f.fields[kVmcsFieldExitControls] == 0x3FFFF && f.writes.size() == 2 && f.writes.front() == kNativeNmiTimerField);
    Fixture idle;
    idle.pending = 0;
    Check(test, "nested entry without saved NMI performs no additional hardware operation",
        idle.Prepare() == NativeNmiKickResult::Idle && idle.calls == 0 && idle.reads.empty() && idle.writes.empty());
    for (u32 mode = 0; mode < 5; ++mode) {
        Fixture deferred;
        if (mode == 0) deferred.state.virtual_pin = deferred.state.physical_pin = 0x16;
        if (mode < 3 && mode != 0) deferred.fields[kVmcsFieldGuestInterruptibilityInfo] = 1ULL << (mode - 1);
        if (mode == 3) deferred.fields[kVmcsFieldGuestInterruptibilityInfo] = 8;
        if (mode == 4) deferred.fields[kVmcsFieldGuestActivityState] = 3;
        deferred.fields[kVmcsFieldPinControls] = deferred.state.physical_pin;
        if (mode == 0) {
            Check(test, "N0 can obtain an owned timer boundary without reflecting or claiming the pending event",
                deferred.Prepare() == NativeNmiKickResult::Armed && deferred.pending == 1 && deferred.claims == 0 &&
                deferred.state.phase == NativeNmiKickPhase::Armed && deferred.fields[kVmcsFieldPinControls] == 0x56);
            continue;
        }
        Check(test, "unsupported or blocked nested NMI keeps pending without an invalid timer reflection",
            deferred.Prepare() == NativeNmiKickResult::Deferred && deferred.pending == 1 && deferred.claims == 0 &&
            deferred.state.phase == NativeNmiKickPhase::Idle && deferred.writes.empty());
    }
    Fixture virtual_block;
    virtual_block.state.virtual_pin = virtual_block.state.physical_pin = 0x3E;
    virtual_block.fields[kVmcsFieldPinControls] = 0x3E;
    virtual_block.fields[kVmcsFieldGuestInterruptibilityInfo] = 8;
    Check(test, "L1 virtual NMI blocking cannot suppress a requested physical NMI exit",
        virtual_block.Prepare() == NativeNmiKickResult::Armed);
}
void CheckExternalInterrupts(TestState& test) {
    for (const bool ack : {false, true}) {
        Fixture f;
        constexpr u32 external_pin = 0x1F;
        const u32 physical_exit = (0x3FFFFU & ~(1U << 15)) | (ack ? 1U << 15 : 0);
        const bool configured = ConfigureNativeNmiKick(f.state, f.binding, external_pin, physical_exit,
            (0x7FULL << 32) | 0x16U, kExitCaps);
        f.fields[kVmcsFieldPinControls] = external_pin;
        f.fields[kVmcsFieldExitControls] = physical_exit;
        const bool armed = configured && f.Prepare() == NativeNmiKickResult::Armed;
        Check(test, "external interrupt controls survive a private NMI timer boundary without changing ACK",
            armed && f.fields[kVmcsFieldPinControls] == (external_pin | kNativeNmiTimer) &&
            f.Observe() == NativeNmiKickResult::Reflect &&
            f.fields[kVmcsFieldPinControls] == external_pin &&
            f.fields[kVmcsFieldExitControls] == physical_exit && f.pending == 0 && f.claims == 1 && f.Project());
    }
}

void CheckL1TimerFence(TestState& test) {
    for (const bool vectored : {false, true}) {
        Fixture f;
        constexpr u32 primary = 0x14000000, pin = 0x5E, exit = 0x43FFFF;
        const u32 event = vectored ? 0x80000306U : 0x123U;
        const bool ready = ConfigureNativeNmiKick(f.state, f.binding, pin, exit, kPinCaps, kExitCaps, 0x3FFFF) &&
            ConfigureNativeNmiStep(f.state, f.binding, primary, kExitCaps);
        f.fields[kVmcsFieldPinControls] = pin;
        f.fields[kVmcsFieldExitControls] = exit;
        f.fields[kVmcsFieldPrimaryControls] = primary;
        f.fields[kVmcsFieldVmentryIntrInfo] = event;
        f.fields[kNativeNmiTimerField] = 31;
        const auto result = f.Prepare();
        Check(test, "L1 timer NMI arbitration uses an owned hardware MTF boundary without overwriting remaining ticks",
            ready && result == NativeNmiKickResult::Armed && f.state.phase == NativeNmiKickPhase::MtfArmed &&
            f.state.timer_mode == 1 && f.state.virtual_exit == 0x3FFFF && f.state.mtf_fence == (vectored ? 2U : 1U) &&
            f.state.displaced_event == event && f.fields[kNativeNmiTimerField] == 31 &&
            f.fields[kVmcsFieldPinControls] == pin && f.fields[kVmcsFieldExitControls] == exit &&
            f.fields[kVmcsFieldPrimaryControls] == (primary | (vectored ? kNativeNmiMonitorTrap : 0U)) &&
            f.fields[kVmcsFieldVmentryIntrInfo] == (vectored ? event : 0x80000700U) && f.pending == 1 && f.claims == 0);
    }
    for (const bool vectored : {false, true}) {
        Fixture f;
        const bool ready = f.Timer();
        const u32 event = vectored ? 0x80000306U : 0x123U;
        f.fields[kVmcsFieldVmentryIntrInfo] = event;
        const bool armed = ready && f.Prepare() == NativeNmiKickResult::Armed;
        f.fields[kNativeNmiTimerField] = 17;
        f.Capture(37);
        const auto observed = f.Observe();
        Check(test, "a physical MTF wake preserves saved timer ticks while reflecting only the owned pending NMI",
            armed && observed == NativeNmiKickResult::Reflect && f.state.phase == NativeNmiKickPhase::Claimed &&
            f.state.remaining_timer == 17 && f.state.timer_capture == 1 && f.fields[kNativeNmiTimerField] == 17 &&
            f.fields[kVmcsFieldPinControls] == 0x5E && f.fields[kVmcsFieldExitControls] == 0x43FFFF &&
            f.fields[kVmcsFieldPrimaryControls] == 0x14000000 &&
            f.fields[kVmcsFieldVmentryIntrInfo] == (vectored ? (event & ~(1U << 31)) : event) &&
            f.pending == 0 && f.claims == 1 && f.Project() && f.physical.raw_reason == 37 && f.projected.raw_reason == 0);
    }
    for (const bool armed : {false, true}) {
        Fixture f;
        const bool ready = f.Timer() && (!armed || f.Prepare() == NativeNmiKickResult::Armed);
        f.fields[kNativeNmiTimerField] = 0;
        f.Capture(52);
        Check(test, "natural L1 timer expiration remains a real52 and never becomes a private NMI receipt",
            ready && f.Observe() == NativeNmiKickResult::Idle && f.state.phase == NativeNmiKickPhase::Idle &&
            f.state.remaining_timer == 0 && f.state.timer_capture == 1 && f.state.mtf_fence == 0 &&
            f.fields[kNativeNmiTimerField] == 0 && f.pending == 1 && f.claims == 0 && !f.Project());
    }
    for (const bool event : {false, true}) {
        Fixture f;
        bool ready = f.Timer();
        if (event) f.fields[kVmcsFieldVmentryIntrInfo] = 0x80000700;
        else {
            f.fields[kVmcsFieldPrimaryControls] |= kNativeNmiMonitorTrap;
            ready = ready && ConfigureNativeNmiStep(f.state, f.binding, 0x1C000000, kExitCaps);
        }
        Check(test, "L1 requested MTF keeps its event and exit ownership during timer-backed NMI delivery",
            ready && f.Prepare() == NativeNmiKickResult::Deferred && f.writes.empty() && f.pending == 1 && f.claims == 0);
    }
    Fixture step;
    bool ready = step.Timer();
    step.fields[kVmcsFieldGuestInterruptibilityInfo] = 1;
    ready = ready && step.Prepare() == NativeNmiKickResult::Armed;
    step.fields[kVmcsFieldGuestInterruptibilityInfo] = 0;
    step.fields[kNativeNmiTimerField] = 1;
    step.Capture(37);
    Check(test, "a shadow-clearing hardware step preserves remaining one without estimating or clamping the timer",
        ready && step.Observe() == NativeNmiKickResult::Continue && step.state.phase == NativeNmiKickPhase::Stepped &&
        step.state.remaining_timer == 1 && step.state.timer_capture == 1 && step.fields[kNativeNmiTimerField] == 1 &&
        step.pending == 1 && step.claims == 0);
    for (const auto phase : {NativeNmiKickPhase::Armed, NativeNmiKickPhase::AckArmed}) {
        Fixture invalid;
        const bool configured = invalid.Timer();
        invalid.state.phase = phase;
        invalid.fields[kNativeNmiTimerField] = 0;
        invalid.Capture(52);
        Check(test, "a legacy private-timer arm cannot claim a natural L1 timer expiration",
            configured && invalid.Observe() == NativeNmiKickResult::Failed && invalid.pending == 1 && invalid.claims == 0);
    }
}

void CheckTimerFenceMetadata(TestState& test) {
    for (u32 fault = 0; fault < 6; ++fault) {
        Fixture f;
        const bool ready = f.Timer();
        f.state.phase = fault < 3 ? NativeNmiKickPhase::MtfArmed :
            fault < 5 ? NativeNmiKickPhase::MtfAckArmed : NativeNmiKickPhase::AckBoundary;
        f.state.mtf_fence = fault == 0 || fault == 3 ? 1U : 2U;
        f.state.displaced_event = fault == 1 || fault == 3 ? 0U :
            fault == 2 ? 0x80000700U : 0x80000306U;
        if (fault == 5) f.state.step_capture = 1;
        Check(test, "C++ and shared assembly reject mismatched private timer fence and event receipts",
            ready && !native_nmi_kick_detail::Capable(f.state));
    }
}

void CheckCapture(TestState& test) {
    Fixture f;
    const bool armed = f.Prepare() == NativeNmiKickResult::Armed;
    f.ResetIo();
    f.late = true;
    Check(test, "timer boundary is disarmed before claiming the old event and preserves a new pending NMI",
        armed && f.Observe() == NativeNmiKickResult::Reflect && f.fields[kVmcsFieldPinControls] == 0x1E &&
        f.pending == 1 && f.claims == 1 && f.state.claimed_capture == 1 && !f.Release());
    u64 rip = 0, flags = 0, event = 0, length = 0;
    Check(test, "software NMI reflection retains physical evidence and guest state without borrowing instruction length",
        f.Project() && f.physical.raw_reason == 52 && f.projected.raw_reason == 0 &&
        f.projected.guest.Get(kVmcsFieldGuestRip, rip) && rip == 0x1122334455667788ULL &&
        f.projected.guest.Get(kVmcsFieldGuestRflags, flags) && flags == 0x10202 &&
        f.projected.metadata.Get(kVmcsFieldVmExitIntrInfo, event) && event == 0x80000202 &&
        !f.projected.metadata.Get(kVmcsFieldVmExitInstructionLength, length) &&
        MatchNativeNmiKickProjection(f.state, f.binding, f.physical, 1, f.projected));
    f.current = f.binding.vmcs01;
    Check(test, "reflection commit retains the held event until a successful HOST12 entry is observed",
        MarkNativeNmiKickReflected(f, f.state, f.binding, 1) && f.state.phase == NativeNmiKickPhase::Reflected &&
        !f.Release() && f.state.claimed_capture == 1);
    Check(test, "normal01 exit confirms only the reflected claim and leaves the late pending event intact",
        ConfirmNativeNmiKickHostEntry(f, f.state, f.binding) && f.state.phase == NativeNmiKickPhase::Idle &&
        f.state.claimed_capture == 0 && f.pending == 1 && f.Release());
    for (u32 reason : {10U, 0U, 31U, 8U, 0x80000021U, 0x80000022U, 0x80000029U}) {
        Fixture prior;
        const bool ready = prior.Prepare() == NativeNmiKickResult::Armed;
        prior.Capture(reason);
        prior.ResetIo();
        Check(test, "first higher-priority exit or bit31 failure cancels kick without replacing that exit or claiming NMI",
            ready && prior.Observe() == NativeNmiKickResult::Idle && prior.physical.raw_reason == reason &&
            prior.pending == 1 && prior.claims == 0 && prior.state.phase == NativeNmiKickPhase::Idle &&
            prior.fields[kVmcsFieldPinControls] == 0x1E && !prior.Project());
    }
}
void CheckFailures(TestState& test) {
    Fixture baseline;
    baseline.Prepare();
    const auto prepare_calls = baseline.calls;
    baseline.ResetIo();
    baseline.Observe();
    const auto observe_calls = baseline.calls;
    for (u32 call = 1; call <= prepare_calls; ++call) {
        Fixture f;
        f.fault_at = call;
        Check(test, "each prepare backend failure retains pending and prevents reuse",
            f.Prepare() == NativeNmiKickResult::Failed && f.pending == 1 && !f.Release());
    }
    for (u32 call = 1; call <= observe_calls; ++call) {
        Fixture f;
        f.Prepare();
        f.ResetIo(call);
        Check(test, "each disarm or claim failure retains event ownership and prevents release",
            f.Observe() == NativeNmiKickResult::Failed && !f.Release() &&
            (f.pending == 1 || f.state.claimed_capture != 0));
    }
    for (u32 fault = 0; fault < 7; ++fault) {
        Fixture f;
        f.Prepare();
        if (fault == 0) f.physical.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0x80000202);
        if (fault == 1) f.current = f.binding.vmcs01;
        if (fault == 2) ++f.binding.epoch;
        if (fault == 3) ++f.binding.sequence;
        if (fault == 4) ++f.binding.generation;
        if (fault == 5) ++f.binding.model_generation;
        if (fault == 6) f.physical.metadata.Put(kVmcsFieldExitReason, 10);
        Check(test, "vectoring stale binding and contradictory physical reason cannot manufacture a new NMI exit",
            f.Observe() == NativeNmiKickResult::Failed && f.pending == 1 && f.claims == 0 && !f.Release());
    }
    Fixture replay;
    replay.state.last_capture = 1;
    Check(test, "an old capture serial cannot be replayed as a new timer boundary",
        replay.Observe() == NativeNmiKickResult::Failed && replay.pending == 1 && !replay.Release());
}
void CheckHostFailure(TestState& test) {
    for (u32 fault = 0; fault < 10; ++fault) {
        Fixture f;
        f.Prepare();
        f.Observe();
        f.current = f.binding.vmcs01;
        MarkNativeNmiKickReflected(f, f.state, f.binding, 1);
        f.ResetIo();
        if (fault == 0) f.fields[kVmcsFieldExitReason] = 0x80000021U;
        if (fault == 1) f.fields[kVmcsFieldVmExitIdtVectoringInfo] = 0x80000202;
        if (fault == 2) f.current = f.binding.vmcs02;
        if (fault == 3) f.completed = false;
        if (fault == 4) f.fields[kVmcsFieldExitReason] = 2;
        if (fault == 5) f.fields[kVmcsFieldExitReason] = 1ULL << 32;
        if (fault == 6) f.fields[kVmcsFieldVmExitIdtVectoringInfo] = 1ULL << 32;
        if (fault == 7) f.fields[kVmcsFieldVmExitIntrInfo] = 1ULL << 32;
        if (fault == 8) f.fields[kVmcsFieldExitReason] = 0;
        if (fault == 9) f.switch_on_event = true;
        const bool confirmed = ConfirmNativeNmiKickHostEntry(f, f.state, f.binding);
        Check(test, "failed HOST12 entry vectoring lost current or incomplete reflection cannot acknowledge the held event",
            confirmed == (fault == 0) && f.state.claimed_capture == 1 && !f.Release() &&
            (fault != 0 || (f.reads.size() == 1 && f.reads.front() == kVmcsFieldExitReason)));
    }
    for (u32 mutation = 1; mutation <= 2; ++mutation) {
        Fixture f;
        f.Prepare();
        f.Observe();
        f.current = f.binding.vmcs01;
        f.mutate_reflection = mutation;
        Check(test, "reflection callback cannot replace a held claim or escape a failed phase",
            !MarkNativeNmiKickReflected(f, f.state, f.binding, 1) && !f.Release() &&
            f.state.phase == NativeNmiKickPhase::Failed && f.state.claimed_capture != 0);
    }
}
void CheckConfiguration(TestState& test) {
    for (u32 fault = 0; fault < 9; ++fault) {
        Fixture f;
        const auto before = f.state;
        auto binding = f.binding;
        u64 pin = kPinCaps, exit = kExitCaps;
        u32 value = 0x1E;
        if (fault == 0) pin &= ~(1ULL << 38);
        if (fault == 1) pin |= 1U << 6;
        if (fault == 2) exit |= 1U << 22;
        if (fault == 3) value = 0x36;
        if (fault == 4) binding.frame += 8;
        if (fault == 5) binding.vmcs02 = binding.vmcs01;
        if (fault == 6) binding.generation = 0;
        if (fault == 7) binding.epoch = 0;
        if (fault == 8) binding.sequence = 0;
        Check(test, "kick configuration rejects missing capability inconsistent controls or stale identity without overwriting state",
            !ConfigureNativeNmiKick(f.state, binding, value, 0x3FFFF, pin, exit) &&
            native_nmi_kick_detail::Same(f.state, before));
    }
    Fixture legacy;
    legacy.pending = 0;
    Check(test, "legal NMI-exiting without virtual NMI remains a zero-operation nested entry",
        legacy.state.virtual_pin == 0x1E && legacy.Prepare() == NativeNmiKickResult::Idle && legacy.calls == 0);
}

void CheckProjectionProof(TestState& test) {
    for (u32 fault = 0; fault < 10; ++fault) {
        Fixture f;
        const bool ready = f.Prepare() == NativeNmiKickResult::Armed && f.Observe() == NativeNmiKickResult::Reflect && f.Project();
        u64 serial = 1;
        if (fault == 0) serial = 2;
        if (fault == 1) f.projected.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x8000030D);
        if (fault == 2) f.projected.metadata.Put(kVmcsFieldVmExitInstructionLength, 2);
        if (fault == 3) f.projected.guest.Put(kVmcsFieldGuestRip, 0x1000);
        if (fault == 4) f.physical.metadata.Put(kVmcsFieldExitReason, 10);
        if (fault == 5) {
            f.physical.guest.Put(kVmcsFieldGuestInterruptibilityInfo, 8);
            f.projected.guest.Put(kVmcsFieldGuestInterruptibilityInfo, 8);
        }
        if (fault == 6) f.physical.entry_failure = true;
        if (fault == 7) f.state.phase = NativeNmiKickPhase::Idle;
        if (fault == 8) ++f.state.claimed_capture;
        if (fault == 9) f.state.pin_capability |= kNativeNmiTimer;
        Check(test, "projection cannot change guest state borrow metadata replay a serial or contradict its physical source",
            ready && !MatchNativeNmiKickProjection(f.state, f.binding, f.physical, serial, f.projected));
    }
}
void CheckTimerReasonAndReceipt(TestState& test) {
    for (const u32 raw : {0x00020034U, 0x41020034U}) {
        Fixture f;
        f.Capture(raw);
        Check(test, "owned timer recognizes basic52 while preserving allowed undefined physical reason bits",
            f.Prepare() == NativeNmiKickResult::Armed && f.Observe() == NativeNmiKickResult::Reflect &&
            f.Project() && f.physical.raw_reason == raw && f.projected.raw_reason == 0 &&
            MatchNativeNmiKickProjection(f.state, f.binding, f.physical, 1, f.projected));
    }
    Fixture f;
    f.Prepare();
    f.Observe();
    f.current = f.binding.vmcs01;
    ++f.state.last_capture;
    Check(test, "reflection cannot publish a held claim whose receipt no longer matches the last capture",
        !MarkNativeNmiKickReflected(f, f.state, f.binding, 1) && !f.Release());
    Fixture stale;
    stale.Prepare();
    stale.Observe();
    stale.current = stale.binding.vmcs01;
    const bool reflected = MarkNativeNmiKickReflected(stale, stale.state, stale.binding, 1);
    stale.state.claimed_capture = stale.state.last_capture = 2;
    Check(test, "host confirmation cannot substitute a different receipt for the completed physical capture",
        reflected && !ConfirmNativeNmiKickHostEntry(stale, stale.state, stale.binding) && !stale.Release());
}

struct CompositeOps {
    Fixture& kick;
    NestedEntryCoordinator& owner;
    NestedEntryTicket& ticket;
    NativeVmEntryControl& control;
    NativeReflectionCommitState& reflection;
    u32 generation;
    bool Identity() const {
        return ValidatePreparedNestedEntry(owner, ticket) && control.phase == NativeVmEntryPhase::Pending02 &&
            IsNativeVmEntryControlValid(control, kick.binding.owner, kick.binding.vmcs02);
    }
    u64 Pending() const { return kick.Pending(); }
    u64 Claim() { return kick.Claim(); }
    bool ReadCurrent(u64& value) { return kick.ReadCurrent(value); }
    bool Read(u32 field, u64& value) { return kick.Read(field, value); }
    bool Write(u32 field, u64 value) { return kick.Write(field, value); }
    bool Restore01() { kick.current = kick.binding.vmcs01; return true; }
    bool WriteField(u32 field, u64 value) { return Write(field, value); }
    bool ReadField(u32 field, u64& value) { return Read(field, value); }
    bool CommitContext(const NativeVmcsImage&) const { return reflection.written == reflection.verified; }
    bool RestoreControl(u64 current, u64 sequence) { return RestoreNativeVmEntryControl(control, current, sequence); }
    bool ReflectionComplete(u64 sequence, u64 serial) const {
        return reflection.finished && !owner.pending && !owner.quarantined && owner.generation == generation &&
            owner.vcpu != nullptr && owner.vcpu->generation == generation + 1 && serial == kick.source_serial && sequence == ticket.sequence &&
            control.phase == NativeVmEntryPhase::Root01 && control.sequence == sequence &&
            IsNativeVmEntryControlValid(control, kick.binding.owner, kick.binding.vmcs01);
    }
};
void CheckComposedReflection(TestState& test) {
    for (u32 scenario = 0; scenario < 4; ++scenario) {
        const bool corrupt = (scenario & 1U) != 0;
        const bool already_armed = (scenario & 2U) != 0;
        Fixture f;
        NestedFixture model;
        NestedEntryCoordinator owner{};
        NestedEntryTicket ticket{};
        auto& control = *new (f.idt.data() + kNativeVmEntryOffset) NativeVmEntryControl{};
        auto& delivery = *new (f.idt.data() + kNativeNmiDeliveryOffset) NativeNmiDelivery{};
        NativeReflectionCommitState commit{};
        bool ready = model.Start() && model.EntryState() &&
            model.WriteField(kVmcsFieldPinControls, 8).status == HvStatus::Success &&
            BindNestedEntryCoordinator(owner, model.cpu, 5, f.binding.cpu);
        const auto launch = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
        ready = ready && DispatchNestedInstructionPrepared(owner, &launch, ticket).action == NestedAction::EnterL2;
        f.binding.epoch = owner.epoch;
        f.binding.sequence = ticket.sequence;
        f.binding.generation = owner.admission.generation;
        f.binding.model_generation = owner.generation;
        ready = ready && ConfigureNativeNmiKick(f.state, f.binding, 8, 0x3FFFF, 0x7E00000000ULL, kExitCaps) &&
            InitializeNativeVmEntryControl(control, f.binding.owner, f.binding.vmcs01) &&
            ArmNativeVmEntryControl(control, f.binding.vmcs02, f.binding.vmcs02, ticket.sequence, false);
        const NativeNmiBinding delivery_binding{f.binding.owner, f.binding.idt, f.binding.vmcs01, f.binding.frame, f.binding.cpu, 0};
        ready = ready && InitializeNativeNmiDelivery(delivery, delivery_binding) &&
            SealNativeNmiWindowCapabilities(delivery, delivery_binding, kPinCaps, 0xFFFFFFFF00000000ULL);
        f.fields[kVmcsFieldPinControls] = 8;
        f.physical.guest.Put(kVmcsFieldGuestRip, 0x1000);
        f.physical.guest.Put(kVmcsFieldGuestRflags, 2);
        CompositeOps ops{f, owner, ticket, control, commit, owner.generation};
        f.pending = already_armed ? 1 : 0;
        ready = ready && PrepareNativeNmiKick(ops, f.state, f.binding) ==
            (already_armed ? NativeNmiKickResult::Armed : NativeNmiKickResult::Idle);
        f.pending = 1;
        NativeNmiKickHardware hardware;
        hardware.pin = f.fields[kVmcsFieldPinControls];
        hardware.exit = f.fields[kVmcsFieldExitControls];
        hardware.timer = f.fields[kNativeNmiTimerField];
        hardware.kick_address = reinterpret_cast<u64>(&f.state);
        hardware.capture_address = reinterpret_cast<u64>(&f.capture);
        ready = ready && HvTestNestedNmiArm(&control, f.current, f.binding.frame, &hardware);
        f.fields[kVmcsFieldPinControls] = hardware.pin;
        f.fields[kNativeNmiTimerField] = hardware.timer;
        f.late = true;
        ready = ready && ObserveNativeNmiKick(ops, f.state, f.binding, f.physical, 1) == NativeNmiKickResult::Reflect && f.Project();
        NativeVmcsImage update = f.projected.metadata;
        update.Put(kVmcsFieldGuestRip, 0x1000);
        NativeReflectionPlan host{};
        host.status = NativeReflectionStatus::Success;
        host.image.Put(kVmcsFieldGuestRip, 0x7000);
        host.image.Put(kVmcsFieldGuestInterruptibilityInfo, 8);
        NativeReflectionCommitInput input{&owner, &ticket, &f.projected, &update, &host, f.binding.vmcs01, f.binding.vmcs02};
        ready = ready && CommitNativeReflection(ops, input, commit) &&
            MarkNativeNmiKickReflected(ops, f.state, f.binding, 1);
        u64 reason = ~u64{0}, event = 0;
        const bool saved = ReadNestedVmcsField(&model.cpu, kVmcsFieldExitReason, &reason) &&
            ReadNestedVmcsField(&model.cpu, kVmcsFieldVmExitIntrInfo, &event);
        Check(test, "shared ASM and real reflection transaction advance model and control while preserving physical52 and held NMI",
            ready && saved && reason == 0 && event == 0x80000202 && f.physical.raw_reason == 52 &&
            f.state.phase == NativeNmiKickPhase::Reflected && !f.Release() && f.pending == 1);
        if (corrupt) ++model.cpu.generation;
        const bool confirmed = ready && ConfirmNativeNmiKickHostEntry(ops, f.state, f.binding);
        Check(test, "host-entry confirmation consumes only the matching completed reflection generation",
            ready && confirmed == !corrupt && f.pending == 1 && f.Release() == !corrupt &&
            f.state.claimed_capture == (corrupt ? 1U : 0U));
    }
}
}  // namespace
void RunNativeNmiKickContract(TestState& test) {
    CheckL1TimerFence(test);
    CheckTimerFenceMetadata(test);
    CheckEntry(test); CheckCapture(test); CheckFailures(test); CheckHostFailure(test); CheckConfiguration(test);
    CheckExternalInterrupts(test);
    CheckComposedReflection(test);
    CheckProjectionProof(test);
    CheckTimerReasonAndReceipt(test);
}
}  // namespace knhv_tests
