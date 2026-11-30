#pragma once

#include "knhv_native_l2_continue_commit.h"
#include "native_nmi_kick_asm_fixture.h"
#include "nested_test_fixture.h"
#include <array>
#include <map>
#include <vector>

namespace knhv_tests::nmi_injection_tests {
using namespace knhv;
struct InjectionFixture {
    alignas(4096) std::array<u8, kNativeHostIdtBytes> idt{};
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    NativeVmEntryControl& entry;
    NativeRootNmiControl& capture;
    NativeNmiDelivery& delivery;
    NativeNmiKick& kick;
    NativeNmiInjection& injection;
    NativeNmiKickBinding binding;
    std::map<u32, u64> fields;
    std::vector<u32> writes;
    volatile u64& pending;
    NativeVmexitCapture physical{};
    NativeVmcs02Plan initial{};
    NativeVmcsImage runtime{}, context{};
    NativeContinuePlan plan{};
    NativeContinueCommitState commit{};
    u64 current = 0x3000, live_serial = 0;
    u32 claims = 0, calls = 0, fault_at = 0, current_reads = 0, fail_current_read = 0;
    bool ready = false, launched = false, late_pending = false, fail_context = false;
    explicit InjectionFixture(const NativeExceptionPolicy& exceptions = {}) : entry(*new (idt.data() + kNativeVmEntryOffset) NativeVmEntryControl{}),
        capture(*new (idt.data() + kNativeRootNmiOffset) NativeRootNmiControl{}),
        delivery(*new (idt.data() + kNativeNmiDeliveryOffset) NativeNmiDelivery{}),
        kick(*new (idt.data() + kNativeNmiKickOffset) NativeNmiKick{}),
        injection(*new (idt.data() + kNativeNmiInjectionOffset) NativeNmiInjection{}),
        binding{0x8000, reinterpret_cast<u64>(idt.data()), 0x4000, 0x2000, 0x3000, 7, 0, 13, 3, 0}, pending(capture.pending) {
        ready = model.Start() && model.EntryState();
        if ((exceptions.bitmap | exceptions.pf_mask | exceptions.pf_match) != 0) {
            ready = ready && model.WriteField(kVmcsFieldExceptionBitmap, exceptions.bitmap).status == HvStatus::Success &&
                model.WriteField(kVmcsFieldPageFaultErrorCodeMask, exceptions.pf_mask).status == HvStatus::Success &&
                model.WriteField(kVmcsFieldPageFaultErrorCodeMatch, exceptions.pf_match).status == HvStatus::Success;
        }
        ready = ready && BindNestedEntryCoordinator(owner, model.cpu, 7, 3);
        const auto launch = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
        ready = ready && DispatchNestedInstructionPrepared(owner, &launch, ticket).action == NestedAction::EnterL2;
        binding.sequence = ticket.sequence; binding.model_generation = owner.generation;
        ready = ready && InitializeNativeVmEntryControl(entry, binding.owner, binding.vmcs01) &&
            ArmNativeVmEntryControl(entry, binding.vmcs02, binding.vmcs02, binding.sequence, false) &&
            InitializeNativeRootNmiControl(capture, binding.owner, binding.idt, binding.cpu) &&
            InitializeNativeNmiDelivery(delivery, {binding.owner, binding.idt, binding.vmcs01, binding.frame, binding.cpu, 0}) &&
            SealNativeNmiWindowCapabilities(delivery, {binding.owner, binding.idt, binding.vmcs01, binding.frame, binding.cpu, 0},
                (0x7EULL << 32) | 0x16, 0xFFFFFFFF00000000ULL) && InitializeNativeNmiKick(kick, binding) &&
            ConfigureNativeNmiKick(kick, binding, 0x16, 0x200, (0x7EULL << 32) | 0x16, 0xFFFFFFFF00000000ULL) &&
            ConfigureNativeNmiStep(kick, binding, 0x14000000, 0xFFFFFFFF00000000ULL) &&
            InitializeNativeNmiInjection(injection, binding) && ConfigureNativeNmiInjection(injection, binding);
        pending = 1;
        fields = {{kVmcsFieldPinControls, 0x16}, {kVmcsFieldExitControls, 0x200}, {kVmcsFieldPrimaryControls, 0x14000000},
            {kVmcsFieldGuestInterruptibilityInfo, 0}, {kVmcsFieldGuestActivityState, 0}, {kVmcsFieldVmentryIntrInfo, 0},
            {kVmcsFieldGuestPendingDebugExceptions, 0}, {kNativeNmiTimerField, 99}, {kVmcsFieldEntryControls, 0x200},
            {kVmcsFieldGuestRflags, 0x10302}, {kVmcsFieldGuestRip, 0x1000}, {kVmcsFieldGuestCr0, 0x80010031},
            {kVmcsFieldGuestDebugctl, 0}, {kVmcsFieldGuestEfer, 0xD01}, {kVmcsFieldGuestRsp, 0x4000}};
        runtime.Put(kVmcsFieldEntryControls, 0x200); runtime.Put(kVmcsFieldExitControls, 0x200);
    }
    bool Touch() { return ++calls != fault_at; }
    bool Identity() {
        return Touch() && ready && ValidatePreparedNestedEntry(owner, ticket) && owner.epoch == binding.epoch &&
            owner.generation == binding.model_generation && entry.sequence == binding.sequence &&
            entry.phase == NativeVmEntryPhase::Pending02 && IsNativeVmEntryControlValid(entry, binding.owner, binding.vmcs02);
    }
    bool ReadCurrent(u64& value) { ++current_reads; value = current; return Touch() && current_reads != fail_current_read; }
    bool Read(u32 field, u64& value) { const auto found = fields.find(field); if (found == fields.end()) return false; value = found->second; return Touch(); }
    bool Write(u32 field, u64 value) { writes.push_back(field); if (!Touch()) return false; fields[field] = value; return true; }
    bool ReadField(u32 field, u64& value) { return Read(field, value); }
    bool WriteField(u32 field, u64 value) { return Write(field, value); }
    bool ReadMsr(u32, u64&) { return false; }
    u64 Pending() const { return pending; }
    u64 Claim() { ++claims; if (!Touch()) return 0; const auto value = pending; pending = late_pending ? 1 : 0; return value; }
    bool CommitContext(const NativeContinuePlan& value) { context = value.context; return Touch() && !fail_context; }
    bool ContinuationComplete(u64 sequence, u64 serial) {
        return Touch() && Identity() && commit.finished && commit.step_serial == serial && serial == live_serial &&
            sequence == binding.sequence && entry.action == NativeVmEntryAction::Resume02;
    }
    NativeNmiStepView Wake() const { return {&kick, binding, live_serial}; }
    NativeNmiInjectionView Injection() const { return {&injection, binding, live_serial}; }
    NativeContinueInput Input() const {
        return {&physical, &initial, &runtime, {0x1234, 0x5678, 0x9ABC, 0x100}, 0, 0, 0, false,
            nullptr, 0, ~u32{0}, Wake(), Injection()};
    }
    NativeContinueCommitInput Transaction() {
        return {&owner, &ticket, &physical, &plan, &runtime, &entry, &launched, binding.owner, binding.vmcs02, Wake(), Injection()};
    }
    void Exit(u32 reason, u64 serial, u32 event = 0) {
        // snapshots model the event boundary without executing a guest handler
        physical = {}; live_serial = serial;
        physical.status = NativeVmexitStatus::Success; physical.raw_reason = reason;
        physical.entry_failure = (reason & (1U << 31)) != 0;
        physical.metadata.Put(kVmcsFieldExitReason, reason);
        if (physical.entry_failure) return;
        const auto entry_event = fields[kVmcsFieldVmentryIntrInfo];
        const auto type = (entry_event >> 8) & 7U;
        if ((entry_event & (1U << 31)) != 0 && type != 1 && type != 7) {
            fields[kVmcsFieldGuestActivityState] = 0;
            fields[kVmcsFieldGuestInterruptibilityInfo] &= ~3ULL;
        }
        if (entry_event == 0x80000202U) fields[kVmcsFieldGuestPendingDebugExceptions] = 0;
        fields[kVmcsFieldVmentryIntrInfo] &= ~(1ULL << 31);
        physical.physical_entry_known = true;
        physical.physical_entry_controls = static_cast<u32>(fields[kVmcsFieldEntryControls]);
        physical.metadata.Put(kVmcsFieldVmExitIntrInfo, event);
        if ((event & (1U << 11)) != 0) physical.metadata.Put(kVmcsFieldVmExitIntrErrorCode, 0);
        physical.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0);
        constexpr u32 guest[] = {kVmcsFieldGuestInterruptibilityInfo, kVmcsFieldGuestActivityState,
            kVmcsFieldGuestPendingDebugExceptions, kVmcsFieldGuestRflags, kVmcsFieldGuestRip, kVmcsFieldGuestCr0,
            kVmcsFieldGuestDebugctl, kVmcsFieldGuestEfer, kVmcsFieldGuestRsp};
        for (const auto field : guest) physical.guest.Put(field, fields[field]);
        if (kick.timer_mode == 1 && (fields[kVmcsFieldExitControls] & kNativeNmiSaveTimer) != 0)
            physical.guest.Put(kNativeNmiTimerField, fields[kNativeNmiTimerField]);
        ObserveNativeVmEntryExit(launched, reason);
    }
    NativeNmiKickHardware Hardware() const {
        NativeNmiKickHardware hw{};
        hw.pin = fields.at(kVmcsFieldPinControls); hw.primary = fields.at(kVmcsFieldPrimaryControls);
        hw.exit = fields.at(kVmcsFieldExitControls); hw.blocking = fields.at(kVmcsFieldGuestInterruptibilityInfo);
        hw.activity = fields.at(kVmcsFieldGuestActivityState); hw.timer = fields.at(kNativeNmiTimerField);
        hw.entry_event = fields.at(kVmcsFieldVmentryIntrInfo);
        hw.kick_address = reinterpret_cast<u64>(&kick); hw.capture_address = reinterpret_cast<u64>(&capture);
        hw.injection_address = reinterpret_cast<u64>(&injection);
        return hw;
    }
    void Apply(const NativeNmiKickHardware& hw) {
        fields[kVmcsFieldPinControls] = hw.pin; fields[kVmcsFieldPrimaryControls] = hw.primary;
        fields[kVmcsFieldExitControls] = hw.exit; fields[kVmcsFieldGuestInterruptibilityInfo] = hw.blocking;
        fields[kVmcsFieldGuestActivityState] = hw.activity; fields[kNativeNmiTimerField] = hw.timer;
        fields[kVmcsFieldVmentryIntrInfo] = hw.entry_event;
    }
    bool Begin() {
        if (!ready || PrepareNativeNmiKick(*this, kick, binding) != NativeNmiKickResult::Armed) return false;
        auto hw = Hardware();
        if (!HvTestNestedNmiArm(&entry, current, binding.frame, &hw)) return false;
        Apply(hw); Exit(52, 1);
        return ObserveNativeNmiInjection(*this, injection, binding, physical, live_serial) == NativeNmiInjectionResult::Idle &&
            ObserveNativeNmiKick(*this, kick, binding, physical, live_serial) == NativeNmiKickResult::Continue;
    }
    bool Timer(u32 remaining, bool intercept = false, bool save = false) {
        const u32 pin = 0x56U | (intercept ? 8U : 0U);
        const u32 requested_exit = 0x200U | (save ? kNativeNmiSaveTimer : 0U);
        const u32 physical_exit = requested_exit | kNativeNmiSaveTimer;
        fields[kVmcsFieldPinControls] = pin;
        fields[kVmcsFieldExitControls] = physical_exit;
        fields[kNativeNmiTimerField] = remaining;
        initial.virtual_pin = pin;
        initial.virtual_exit = requested_exit;
        runtime.Put(kVmcsFieldExitControls, physical_exit);
        return ready && ConfigureNativeNmiKick(kick, binding, pin, physical_exit,
            (0x7EULL << 32) | 0x16, 0xFFFFFFFF00000000ULL, requested_exit);
    }
    bool BeginTimer(u32 remaining, u32 entry_event = 0) {
        if (!Timer(remaining)) return false;
        fields[kVmcsFieldVmentryIntrInfo] = entry_event;
        if (PrepareNativeNmiKick(*this, kick, binding) != NativeNmiKickResult::Armed) return false;
        Exit(37, 1);
        return ObserveNativeNmiInjection(*this, injection, binding, physical, live_serial) == NativeNmiInjectionResult::Idle &&
            ObserveNativeNmiKick(*this, kick, binding, physical, live_serial) == NativeNmiKickResult::Continue;
    }
    bool AckFenceCpp() {
        return PrepareNativeNmiAckFence(*this, kick, Injection()) == NativeNmiKickResult::Armed;
    }
    bool Reserve() { return ReserveNativeNmiInjection(*this, injection, Wake(), physical) == NativeNmiInjectionResult::Claimed; }
    bool Build() { return BuildNativeContinuePlan(Input(), plan) == NativeContinueStatus::Success; }
    bool Commit() { return CommitNativeContinue(*this, Transaction(), commit); }
    bool Mark() { return MarkNativeNmiInjectionArmed(*this, injection, Wake(), physical); }
    bool Complete() { return CompleteNativeNmiWake(*this, kick, Wake(), physical); }
    bool Publish() { return Reserve() && Build() && Commit() && Mark() && Complete(); }
    bool AckFence() {
        if (PrepareNativeNmiAckFence(*this, kick, Injection()) != NativeNmiKickResult::Armed) return false;
        auto hw = Hardware();
        if (!HvTestNestedNmiArm(&entry, current, binding.frame, &hw)) return false;
        Apply(hw); return true;
    }
    void ResetIo(u32 failure = 0) { calls = 0; fault_at = failure; current_reads = 0; fail_current_read = 0; writes.clear(); }
    bool Release() const {
        return CanReleaseNativeNmiKick(kick, binding) && CanReleaseNativeNmiInjection(injection, binding) &&
            CanReleaseNativeRootNmiControl(capture, binding.owner, binding.idt, binding.cpu);
    }
    void ArmedFixture() {
        live_serial = kick.last_capture = 1; pending = 0; launched = true;
        injection.origin_capture = injection.last_capture = 1; injection.phase = NativeNmiInjectionPhase::Armed;
        ResumeNativeVmEntryControl(entry, current, binding.sequence, true);
        fields[kVmcsFieldVmentryIntrInfo] = 0x80000202U; fields[kVmcsFieldGuestInterruptibilityInfo] = 8;
    }
};
}  // namespace knhv_tests::nmi_injection_tests
