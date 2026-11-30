#include "test_support.h"
#include "knhv_native_nmi_kick.h"
#include "knhv_native_l2_continue.h"
#include "knhv_native_l2_continue_commit.h"
#include "nested_test_fixture.h"
#include "native_nmi_kick_asm_fixture.h"
#include <array>
#include <map>

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kPin = (0x7EULL << 32) | 0x16U;
constexpr u64 kCaps = 0xFFFFFFFF00000000ULL;
bool CorruptField(NativeVmcsImage& image, u32 field, u64 value) {
    // Put normalizes field widths, so malformed capture evidence must bypass it
    for (u32 index = 0; index < image.count; ++index) {
        if (image.fields[index].field == field) { image.fields[index].value = value; return true; }
    }
    return false;
}
struct StepFixture {
    alignas(4096) std::array<u8, kNativeHostIdtBytes> idt{};
    NativeVmEntryControl& entry;
    NativeRootNmiControl& capture;
    NativeNmiDelivery& delivery;
    NativeNmiKick& state;
    NativeNmiKickBinding binding;
    std::map<u32, u64> fields;
    u64 current = 0x3000;
    u32 calls = 0, fault_at = 0, writes = 0, claims = 0;
    bool continuation_complete = true;
    u32 mutate_complete = 0;
    StepFixture(u64 sequence = 11, u32 generation = 17) : entry(*new (idt.data() + kNativeVmEntryOffset) NativeVmEntryControl{}),
        capture(*new (idt.data() + kNativeRootNmiOffset) NativeRootNmiControl{}),
        delivery(*new (idt.data() + kNativeNmiDeliveryOffset) NativeNmiDelivery{}),
        state(*new (idt.data() + kNativeNmiKickOffset) NativeNmiKick{}),
        binding{0x8000, reinterpret_cast<u64>(idt.data()), 0x4000, 0x2000, 0x3000, 7, sequence, 13, 3, generation} {
        InitializeNativeVmEntryControl(entry, binding.owner, binding.vmcs01);
        ArmNativeVmEntryControl(entry, binding.vmcs02, binding.vmcs02, binding.sequence, false);
        InitializeNativeRootNmiControl(capture, binding.owner, binding.idt, binding.cpu);
        InitializeNativeNmiDelivery(delivery, {binding.owner, binding.idt, binding.vmcs01, binding.frame, binding.cpu, 0});
        SealNativeNmiWindowCapabilities(delivery, {binding.owner, binding.idt, binding.vmcs01, binding.frame, binding.cpu, 0}, kPin, kCaps);
        InitializeNativeNmiKick(state, binding);
        ConfigureNativeNmiKick(state, binding, 0x1E, 0x200, kPin, kCaps);
        ConfigureNativeNmiStep(state, binding, 0x14000000, kCaps);
        capture.pending = 1;
        fields = {{kVmcsFieldPinControls, 0x1E}, {kVmcsFieldExitControls, 0x200},
            {kVmcsFieldPrimaryControls, 0x14000000}, {kVmcsFieldVmentryIntrInfo, 0},
            {kVmcsFieldGuestInterruptibilityInfo, 1}, {kVmcsFieldGuestActivityState, 0}, {kNativeNmiTimerField, 99}};
    }
    bool Touch() { return ++calls != fault_at; }
    bool Identity() { return Touch(); }
    bool ReadCurrent(u64& value) { value = current; return Touch(); }
    bool Read(u32 field, u64& value) { const auto found = fields.find(field); if (found == fields.end()) return false; value = found->second; return Touch(); }
    bool Write(u32 field, u64 value) { ++writes; if (!Touch()) return false; fields[field] = value; return true; }
    u64 Pending() const { return capture.pending; }
    u64 Claim() { ++claims; const auto value = capture.pending; capture.pending = 0; return value; }
    NativeNmiKickResult Prepare() { return PrepareNativeNmiKick(*this, state, binding); }
    bool ContinuationComplete(u64 sequence, u64 serial) {
        if (mutate_complete == 1) ++state.binding.epoch;
        if (mutate_complete == 2) current = binding.vmcs01;
        if (mutate_complete == 3) ++state.step_capture;
        return Touch() && continuation_complete && sequence == binding.sequence && serial != 0;
    }
    NativeVmexitCapture Exit(u32 reason = 37) const {
        NativeVmexitCapture result{};
        result.status = NativeVmexitStatus::Success;
        result.raw_reason = reason;
        result.entry_failure = (reason & (1U << 31)) != 0;
        result.metadata.Put(kVmcsFieldExitReason, reason);
        if (result.entry_failure) return result;
        result.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0);
        result.metadata.Put(kVmcsFieldVmExitIntrInfo, 0);
        result.guest.Put(kVmcsFieldGuestInterruptibilityInfo, fields.at(kVmcsFieldGuestInterruptibilityInfo));
        result.guest.Put(kVmcsFieldGuestActivityState, fields.at(kVmcsFieldGuestActivityState));
        result.guest.Put(kVmcsFieldGuestRip, 0x1000);
        result.guest.Put(kVmcsFieldGuestRflags, 0x10302);
        result.guest.Put(kVmcsFieldGuestPendingDebugExceptions, 0x4000);
        result.guest.Put(kVmcsFieldGuestDebugctl, 0);
        result.guest.Put(kVmcsFieldGuestCr0, 0x80010031);
        result.guest.Put(kVmcsFieldGuestEfer, 0xD01);
        return result;
    }
    NativeNmiKickHardware Hardware() const {
        NativeNmiKickHardware hw{};
        hw.pin = fields.at(kVmcsFieldPinControls);
        hw.primary = fields.at(kVmcsFieldPrimaryControls);
        hw.exit = fields.at(kVmcsFieldExitControls);
        hw.blocking = fields.at(kVmcsFieldGuestInterruptibilityInfo);
        hw.activity = fields.at(kVmcsFieldGuestActivityState);
        hw.entry_event = fields.at(kVmcsFieldVmentryIntrInfo);
        hw.kick_address = reinterpret_cast<u64>(&state);
        hw.capture_address = reinterpret_cast<u64>(&capture);
        return hw;
    }
};

void CheckSteppingEntry(TestState& test) {
    for (const u64 shadow : {1ULL, 2ULL}) {
        StepFixture f;
        f.fields[kVmcsFieldGuestInterruptibilityInfo] = shadow;
        Check(test, "STI and MOVSS use an owned monitor trap without clearing shadow or consuming NMI",
            f.Prepare() == NativeNmiKickResult::Armed && f.state.phase == NativeNmiKickPhase::Stepping &&
            f.fields[kVmcsFieldPrimaryControls] == 0x1C000000 && f.fields[kVmcsFieldPinControls] == 0x1E &&
            f.fields[kNativeNmiTimerField] == 99 && f.fields[kVmcsFieldGuestInterruptibilityInfo] == shadow &&
            f.capture.pending == 1 && f.claims == 0 && f.writes == 1 && !CanReleaseNativeNmiKick(f.state, f.binding));
    }
    for (u32 mode = 0; mode < 7; ++mode) {
        StepFixture f;
        if (mode == 0) {
            f.fields[kVmcsFieldPrimaryControls] |= kNativeNmiMonitorTrap;
            ConfigureNativeNmiStep(f.state, f.binding, 0x1C000000, kCaps);
        }
        if (mode == 1) f.fields[kVmcsFieldVmentryIntrInfo] = 0x80000700;
        if (mode == 2) f.fields[kVmcsFieldGuestInterruptibilityInfo] = 9;
        if (mode == 3) f.fields[kVmcsFieldGuestActivityState] = 1;
        if (mode == 4) f.fields[kVmcsFieldGuestActivityState] = 2;
        if (mode == 5) f.fields[kVmcsFieldGuestActivityState] = 3;
        if (mode == 6) ConfigureNativeNmiStep(f.state, f.binding, 0x14000000, kCaps & ~(1ULL << 59));
        Check(test, "L1 MTF requests, real blocking and unsupported activity or capabilities retain their own semantics",
            f.Prepare() == NativeNmiKickResult::Deferred && f.writes == 0 && f.capture.pending == 1 &&
            f.state.phase == NativeNmiKickPhase::Idle);
    }
    StepFixture idle;
    idle.capture.pending = 0;
    Check(test, "a configured step source without pending NMI adds no hardware operation",
        idle.Prepare() == NativeNmiKickResult::Idle && idle.calls == 0 && idle.writes == 0);
}

void CheckObserveAndContinue(TestState& test) {
    for (u32 scenario = 0; scenario < 3; ++scenario) {
        StepFixture f;
        bool ready = f.Prepare() == NativeNmiKickResult::Armed;
        f.fields[kVmcsFieldGuestInterruptibilityInfo] = scenario == 2 ? 2 : 0;
        f.fields[kVmcsFieldGuestActivityState] = scenario == 1 ? 1 : 0;
        auto physical = f.Exit();
        ready = ready && ObserveNativeNmiKick(f, f.state, f.binding, physical, 1) == NativeNmiKickResult::Continue;
        NativeVmcs02Plan initial{};
        NativeVmcsImage runtime{};
        runtime.Put(kVmcsFieldEntryControls, 0x200);
        runtime.Put(kVmcsFieldExitControls, 0x200);
        NativeContinueInput input{&physical, &initial, &runtime, {0x1234, 0x5678, 0x9ABC, 0x100}};
        input.nmi_step = {&f.state, f.binding, 1};
        NativeContinuePlan plan{};
        ready = ready && BuildNativeContinuePlan(input, plan) == NativeContinueStatus::Success;
        bool unchanged = plan.context.count == physical.guest.count;
        for (u32 index = 0; index < physical.guest.count; ++index) {
            const auto& field = physical.guest.fields[index];
            u64 value = 0, written = 0;
            unchanged &= plan.context.Get(field.field, value) && value == field.value && !plan.writes.Get(field.field, written);
        }
        Check(test, "owned37 resumes active, HLT and renewed shadow without retiring RIP RF BS or guest activity",
            ready && unchanged && plan.writes.count == 4 && plan.registers.rax == 0x1234 && plan.registers.xss == 0x100 &&
            f.capture.pending == 1 && f.claims == 0 && f.state.phase == NativeNmiKickPhase::Stepped &&
            f.fields[kVmcsFieldPrimaryControls] == 0x14000000 && !CanReleaseNativeNmiKick(f.state, f.binding));
        input.nmi_step.serial = 2;
        Check(test, "a different capture serial cannot authorize passive monitor-trap continuation",
            BuildNativeContinuePlan(input, plan) == NativeContinueStatus::UnsupportedState);
        Check(test, "only a completed continuation consumes the step receipt before the next entry",
            CompleteNativeNmiStep(f, f.state, f.binding, physical, 1) && f.state.phase == NativeNmiKickPhase::Idle &&
            f.state.step_capture == 0 && f.capture.pending == 1 &&
            f.Prepare() == NativeNmiKickResult::Armed &&
            f.state.phase == (scenario == 2 ? NativeNmiKickPhase::Stepping : NativeNmiKickPhase::Armed));
    }
    for (u32 reason : {10U, 12U, 0U, 8U, 2U, 0x80000021U, 0x80000022U}) {
        StepFixture f;
        bool ready = f.Prepare() == NativeNmiKickResult::Armed;
        const auto physical = f.Exit(reason);
        ready = ready && ObserveNativeNmiKick(f, f.state, f.binding, physical, 1) == NativeNmiKickResult::Idle;
        Check(test, "a first competing exit or bit31 cancels owned MTF without replacing the exit or taking NMI",
            ready && f.state.phase == NativeNmiKickPhase::Idle && f.state.step_capture == 0 && f.capture.pending == 1 &&
            f.fields[kVmcsFieldPrimaryControls] == 0x14000000 && !IsNativeNmiStepSource({&f.state, f.binding, 1}, physical));
    }
}

void CheckStepFailures(TestState& test) {
    StepFixture baseline;
    baseline.Prepare();
    const auto prepare_calls = baseline.calls;
    baseline.calls = 0;
    auto physical = baseline.Exit();
    ObserveNativeNmiKick(baseline, baseline.state, baseline.binding, physical, 1);
    const auto observe_calls = baseline.calls;
    for (u32 stage = 0; stage < 2; ++stage) for (u32 call = 1; call <= (stage == 0 ? prepare_calls : observe_calls); ++call) {
        StepFixture f;
        if (stage == 1) f.Prepare();
        f.calls = 0; f.fault_at = call;
        const auto result = stage == 0 ? f.Prepare() : ObserveNativeNmiKick(f, f.state, f.binding, physical, 1);
        Check(test, "every step prepare or disarm failure retains pending and prevents reuse",
            result == NativeNmiKickResult::Failed && f.capture.pending == 1 && !CanReleaseNativeNmiKick(f.state, f.binding));
    }
    for (u32 fault = 0; fault < 12; ++fault) {
        StepFixture f;
        f.Prepare();
        auto event = f.Exit();
        if (fault == 0) event.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0x80000202);
        if (fault == 1) event.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000301);
        bool corrupted = true;
        if (fault == 2) corrupted = CorruptField(event.metadata, kVmcsFieldVmExitIntrInfo, 1ULL << 32);
        if (fault == 3) event.metadata.Put(kVmcsFieldExitReason, 10);
        if (fault == 4) event.guest.Put(kVmcsFieldGuestActivityState, 2);
        if (fault == 5) corrupted = CorruptField(event.guest, kVmcsFieldGuestInterruptibilityInfo, 1ULL << 32);
        const bool observed = ObserveNativeNmiKick(f, f.state, f.binding, event, 1) == NativeNmiKickResult::Continue;
        if (fault >= 6) {
            if (fault == 6) f.continuation_complete = false;
            if (fault >= 7 && fault <= 9) f.mutate_complete = fault - 6;
            if (fault == 10) ++f.binding.sequence;
            if (fault == 11) f.fault_at = f.calls + 2;
        }
        Check(test, "bad step evidence or a failed final continuation proof cannot consume its receipt",
            corrupted && (fault < 6 ? !observed : observed && !CompleteNativeNmiStep(f, f.state, f.binding, event, 1)) &&
            f.capture.pending == 1 && !CanReleaseNativeNmiKick(f.state, f.binding), std::to_string(fault));
    }
}

void CheckLateStep(TestState& test) {
    for (u32 prefix = 0; prefix < 3; ++prefix) {
        StepFixture f;
        auto hw = f.Hardware();
        if (prefix != 0) f.state.phase = NativeNmiKickPhase::Stepping;
        if (prefix == 2) hw.primary |= kNativeNmiMonitorTrap;
        Check(test, "shared late ASM completes each legal MTF prefix without touching pin timer or pending",
            HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw) && hw.operations == 8 &&
            hw.primary == 0x1C000000 && hw.pin == 0x1E && hw.timer == 99 &&
            f.state.phase == NativeNmiKickPhase::Stepping && f.capture.pending == 1 &&
            f.state.virtual_pin == 0x1E && f.state.physical_primary == 0x14000000);
    }
    for (u32 operation = 1; operation <= 8; ++operation) {
        StepFixture f;
        auto hw = f.Hardware();
        hw.fail_at = operation;
        Check(test, "every late step VMCS failure retains the event and sealed frame",
            !HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw) && hw.operations == operation &&
            f.capture.pending == 1 && hw.before_rsp == hw.after_rsp);
        StepFixture interrupted;
        auto shared = interrupted.Hardware();
        shared.interrupt_at = operation;
        Check(test, "a completed later handler cannot have its owned MTF OR undone by an earlier prefix",
            HvTestNestedNmiArm(&interrupted.entry, interrupted.current, interrupted.binding.frame, &shared) &&
            shared.primary == 0x1C000000 && shared.pin == 0x1E && shared.timer == 99 && interrupted.capture.received == 1 &&
            interrupted.capture.pending == 1 && interrupted.state.phase == NativeNmiKickPhase::Stepping);
    }
    for (u32 scenario = 0; scenario < 4; ++scenario) {
        StepFixture f;
        auto hw = f.Hardware();
        if (scenario == 0) hw.entry_event = 0x80000700;
        if (scenario == 1) { f.state.physical_primary |= kNativeNmiMonitorTrap; hw.primary |= kNativeNmiMonitorTrap; }
        if (scenario == 2) hw.primary |= kNativeNmiMonitorTrap;
        if (scenario == 3) { f.capture.pending = 0; f.state.phase = NativeNmiKickPhase::Stepped; }
        const bool armed = HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw);
        Check(test, "L1 monitor traps remain L1 owned and unknown or unconsumed MTF state cannot enter",
            armed == (scenario < 2) && (scenario >= 2 || f.state.phase == NativeNmiKickPhase::Idle));
    }
    for (u32 failure = 0; failure <= 8; ++failure) {
        StepFixture f;
        auto hw = f.Hardware(); hw.fail_at = failure;
        std::array<u64, 15> input{}, output{};
        for (u32 index = 0; index < input.size(); ++index) input[index] = 0xABCD000000001000ULL + index;
        const bool result = HvTestNestedNmiRegisters(&f.entry, f.current, f.binding.frame, &hw, input.data(), output.data());
        Check(test, "late monitor-trap success and every failure preserve all fifteen GPRs",
            result == (failure == 0) && input == output && f.capture.pending == 1);
    }
}

void CheckStepCorruption(TestState& test) {
    for (u32 operation : {1U, 2U, 5U, 8U}) {
        StepFixture f;
        auto hw = f.Hardware(); hw.corrupt_at = operation;
        Check(test, "late MTF control contradictions cannot authorize entry",
            !HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw) && f.capture.pending == 1);
    }
    for (u32 fault = 0; fault < 12; ++fault) {
        StepFixture f;
        auto hw = f.Hardware();
        if (fault == 0) f.state.step_ready = 2;
        if (fault == 1) f.state.primary_capability = 0;
        if (fault == 2) f.state.physical_primary ^= 1;
        if (fault == 3) f.state.primary_capability |= kNativeNmiMonitorTrap;
        if (fault == 4) f.state.step_capture = 1;
        if (fault == 5) f.state.phase = NativeNmiKickPhase::Failed;
        if (fault == 6) hw.entry_event = 1ULL << 32;
        if (fault == 7) hw.activity = 1ULL << 32;
        if (fault == 8) hw.blocking = 1ULL << 32;
        if (fault == 9) hw.primary |= 1ULL << 32;
        if (fault >= 10) f.state.phase = NativeNmiKickPhase::Stepping;
        if (fault == 10) hw.blocking = 0;
        if (fault == 11) hw.entry_event = 0x80000700;
        Check(test, "late stepping rejects malformed capabilities widths receipts and contradictory armed sources",
            !HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw) && f.capture.pending == 1 &&
            hw.before_rsp == hw.after_rsp, std::to_string(fault));
    }
    for (u32 fault = 0; fault < 5; ++fault) {
        StepFixture f;
        f.Prepare();
        if (fault == 0) ++f.entry.sequence;
        if (fault == 1) f.entry.expected_vmcs = f.binding.vmcs01;
        if (fault == 2) ++f.binding.cpu;
        if (fault == 3) f.state.phase = NativeNmiKickPhase::Stepped;
        if (fault == 4) f.state.phase = NativeNmiKickPhase::Failed;
        Check(test, "the host confirmation prefix rejects mismatched02 and terminal step records",
            !CanDeferNativeNmiHostConfirmation(f.state, f.binding, f.entry));
    }
}

struct StepCommitOps {
    StepFixture& f;
    NestedEntryCoordinator& owner;
    NestedEntryTicket& ticket;
    NativeContinueCommitState& commit;
    u32 writes = 0, currents = 0;
    u32 fail_write = 0, fail_current = 0;
    bool ReadCurrent(u64& value) { ++currents; value = f.current; return currents != fail_current; }
    bool WriteField(u32 field, u64 value) { if (++writes == fail_write) return false; f.fields[field] = value; return true; }
    bool ReadField(u32 field, u64& value) { return f.Read(field, value); }
    bool ReadMsr(u32, u64&) { return false; }
    bool CommitContext(const NativeContinuePlan& plan) {
        return ValidatePreparedNestedEntry(owner, ticket) && f.state.phase == NativeNmiKickPhase::Stepped &&
            plan.registers.rax == 0x1234 && f.capture.pending == 1;
    }
    bool ContinuationComplete(u64 sequence, u64 serial) const {
        return commit.finished && commit.step_serial == serial && ValidatePreparedNestedEntry(owner, ticket) &&
            sequence == ticket.sequence && f.entry.action == NativeVmEntryAction::Resume02;
    }
};

void CheckComposedStep(TestState& test) {
    for (u32 scenario = 0; scenario < 4; ++scenario) {
        NestedFixture model;
        NestedEntryCoordinator owner{};
        NestedEntryTicket ticket{};
        bool ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 7, 3);
        const auto launch = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
        ready = ready && DispatchNestedInstructionPrepared(owner, &launch, ticket).action == NestedAction::EnterL2;
        StepFixture f(ticket.sequence, owner.generation);
        ready = ready && f.Prepare() == NativeNmiKickResult::Armed &&
            CanDeferNativeNmiHostConfirmation(f.state, f.binding, f.entry);
        auto hw = f.Hardware();
        ready = ready && HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw);
        f.fields[kVmcsFieldPrimaryControls] = hw.primary;
        f.fields[kVmcsFieldGuestInterruptibilityInfo] = 0;
        auto physical = f.Exit();
        ready = ready && ObserveNativeNmiKick(f, f.state, f.binding, physical, 1) == NativeNmiKickResult::Continue &&
            !CanDeferNativeNmiHostConfirmation(f.state, f.binding, f.entry);
        NativeVmcs02Plan initial{};
        NativeVmcsImage runtime{};
        runtime.Put(kVmcsFieldEntryControls, 0x200); runtime.Put(kVmcsFieldExitControls, 0x200);
        NativeContinueInput input{&physical, &initial, &runtime, {0x1234, 0x5678, 0x9ABC, 0x100}};
        input.nmi_step = {&f.state, f.binding, 1};
        NativeContinuePlan plan{};
        ready = ready && BuildNativeContinuePlan(input, plan) == NativeContinueStatus::Success;
        bool launched = false;
        ready = ready && ObserveNativeVmEntryExit(launched, physical.raw_reason);
        NativeContinueCommitState commit{};
        StepCommitOps ops{f, owner, ticket, commit};
        const NativeContinueCommitInput transaction{&owner, &ticket, &physical, &plan, &runtime, &f.entry, &launched,
            f.binding.owner, f.binding.vmcs02, input.nmi_step};
        if (scenario == 1) {
            commit.finished = true;
            commit.step_serial = 0;
            ResumeNativeVmEntryControl(f.entry, f.current, f.binding.sequence, true);
        } else {
            if (scenario == 2) ops.fail_write = 1;
            if (scenario == 3) ops.fail_current = 2;
            const bool committed = CommitNativeContinue(ops, transaction, commit);
            ready = ready && committed == (scenario == 0);
        }
        const bool completed = ready && CompleteNativeNmiStep(ops, f.state, f.binding, physical, 1);
        Check(test, "the real prefix ASM Observe and Continue transaction consumes only this published capture",
            ready && completed == (scenario == 0) && f.capture.pending == 1 && f.claims == 0 &&
            f.state.phase == (scenario == 0 ? NativeNmiKickPhase::Idle : NativeNmiKickPhase::Failed) &&
            model.cpu.generation == f.binding.model_generation && owner.pending &&
            (scenario == 0 ? ValidatePreparedNestedEntry(owner, ticket) && f.state.step_capture == 0 && commit.step_serial == 1 :
                f.state.step_capture == 1 && !CanReleaseNativeNmiKick(f.state, f.binding)), std::to_string(scenario));
    }
}
}  // namespace
void RunNativeNmiStepContract(TestState& test) {
    CheckSteppingEntry(test); CheckObserveAndContinue(test); CheckStepFailures(test); CheckLateStep(test);
    CheckStepCorruption(test); CheckComposedStep(test);
}
}  // namespace knhv_tests
