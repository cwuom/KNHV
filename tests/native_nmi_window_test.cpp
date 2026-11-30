#include "test_support.h"
#include "knhv_native_nmi_window.h"
#include <array>

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kPin = (0x3EULL << 32) | 0x16U;
constexpr u64 kPrimary = 0xFFFFFFFF00000000ULL;
struct Mock {
    u64 pin = 0x3E, primary = 0x14000000;
    u32 operations = 0, fail_at = 0, corrupt_at = 0, reserved = 0;
    u64 control_after = 0, current_after = 0, before_rsp = 0, after_rsp = 0;
};
static_assert(sizeof(Mock) == 0x40);
extern "C" bool HvTestRootNmiArm(NativeVmEntryControl*, u64, u64, Mock*);
extern "C" bool HvTestRootNmiRegisters(NativeVmEntryControl*, u64, u64, Mock*, const u64*, u64*);
extern "C" u64 HvTestRootNmiLateFrame(NativeVmEntryControl*, u64*, u64*);
extern "C" void HvTestRootNmiRanges(u64*);
struct Fixture {
    alignas(4096) std::array<u8, kNativeHostIdtBytes> idt{};
    NativeVmEntryControl& entry;
    NativeRootNmiControl& capture;
    NativeNmiDelivery& delivery;
    NativeNmiBinding binding;
    Mock mock;
    Fixture() : entry(*new (idt.data() + kNativeVmEntryOffset) NativeVmEntryControl{}),
        capture(*new (idt.data() + kNativeRootNmiOffset) NativeRootNmiControl{}),
        delivery(*new (idt.data() + kNativeNmiDeliveryOffset) NativeNmiDelivery{}),
        binding{0x8000, reinterpret_cast<u64>(idt.data()), 0x2000, 0x4000, 3, 0} {
        InitializeNativeVmEntryControl(entry, binding.owner, binding.vmcs01);
        InitializeNativeRootNmiControl(capture, binding.owner, binding.idt_base, binding.cpu);
        InitializeNativeNmiDelivery(delivery, binding);
        SealNativeNmiWindowCapabilities(delivery, binding, kPin, kPrimary);
        capture.pending = 1;
    }
    bool Arm() { return HvTestRootNmiArm(&entry, binding.vmcs01, binding.frame, &mock); }
};
struct ClearOps {
    Fixture& fixture;
    u32 claims = 0;
    bool Identity() const { return true; }
    u64 Pending() const { return fixture.capture.pending; }
    u64 Claim() { ++claims; const u64 prior = fixture.capture.pending; fixture.capture.pending = 0; return prior; }
    bool Read(u32 field, u64& value) const {
        if (field == kVmcsFieldPinControls) value = fixture.mock.pin;
        else if (field == kVmcsFieldPrimaryControls) value = fixture.mock.primary;
        else return false;
        return true;
    }
    bool Write(u32 field, u64 value) {
        if (field != kVmcsFieldPrimaryControls) return false;
        fixture.mock.primary = value;
        fixture.capture.pending = 1;
        return true;
    }
};
void CheckCapability(TestState& test) {
    for (u32 failure = 0; failure < 6; ++failure) {
        u64 pin = kPin, primary = kPrimary;
        if (failure == 0) pin &= ~(1ULL << 35);
        if (failure == 1) pin &= ~(1ULL << 37);
        if (failure == 2) primary &= ~(1ULL << 54);
        if (failure == 3) primary |= kNativeRootNmiWindow;
        if (failure == 4) pin |= 1ULL << 6;
        if (failure == 5) pin |= 1;
        u32 target = 99;
        Fixture f;
        f.delivery.window_ready = f.delivery.pin_capability = f.delivery.primary_capability = 0;
        Check(test, "Root NMI requires both pins and a window that can be set and cleared without timer",
            !BuildNativeRootNmiPins(pin, primary, target) && target == 0 &&
            !SealNativeNmiWindowCapabilities(f.delivery, f.binding, pin, primary));
    }
    Fixture f;
    u32 target = 0;
    Check(test, "core capability proof is sealed before entry without a nested MSR bank",
        BuildNativeRootNmiPins(kPin, kPrimary, target) && target == 0x3E &&
        SealNativeNmiWindowCapabilities(f.delivery, f.binding, kPin, kPrimary) &&
        !SealNativeNmiWindowCapabilities(f.delivery, f.binding, kPin, kPrimary & ~(1ULL << 50)) &&
        f.delivery.primary_capability == kPrimary);
    for (u32 info : {0x80000202U, 0x80001202U}) {
        Check(test, "physical NMI classification does not depend on its undefined unblocking bit",
            IsNativeRootPhysicalNmi(0, info));
    }
    for (u32 info : {0U, 0x80000308U, 0x80000203U, 0x80000A02U, 0x80002202U}) {
        Check(test, "invalid NMI metadata cannot consume a physical event",
            !IsNativeRootPhysicalNmi(0, info));
    }
    Check(test, "asynchronous exits never borrow stale instruction length or accept bit31",
        IsNativeRootAsyncExit(0) && IsNativeRootAsyncExit(8) && !IsNativeRootAsyncExit(10) &&
        !IsNativeRootAsyncExit(0x80000000U) && !IsNativeRootPhysicalNmi(0x80000000U, 0x80000202U));
    Fixture window;
    window.delivery.window_armed = 1;
    Check(test, "window exit requires registered ownership and a live hardware control",
        IsNativeRootNmiWindowExit(8, kNativeRootNmiWindow, window.delivery) &&
        !IsNativeRootNmiWindowExit(8, 0, window.delivery) &&
        !IsNativeRootNmiWindowExit(0x80000008U, kNativeRootNmiWindow, window.delivery));
    window.delivery.window_armed = 0;
    Check(test, "an unregistered window cannot cycle through the empty fast path",
        !IsNativeRootNmiWindowExit(8, kNativeRootNmiWindow, window.delivery));
}
void CheckArm(TestState& test) {
    Fixture f;
    Check(test, "shared late ASM sets only window and retains pending without claim or acknowledgement",
        f.Arm() && f.mock.operations == 4 && f.mock.primary == (0x14000000U | kNativeRootNmiWindow) &&
        f.capture.pending == 1 && f.capture.received == 0 && f.delivery.armed_attempt == 0 &&
        f.mock.control_after == reinterpret_cast<u64>(&f.entry) && f.mock.current_after == f.binding.vmcs01 &&
        f.mock.before_rsp == f.mock.after_rsp && f.delivery.window_armed == 1 &&
        !CanReleaseNativeNmiDelivery(f.delivery, f.binding));
    f.mock.operations = 0;
    Check(test, "late ASM arm is idempotent and cannot clear an already armed window",
        f.Arm() && f.mock.operations == 2 && (f.mock.primary & kNativeRootNmiWindow) != 0);
    Fixture idle;
    idle.capture.pending = 0;
    Check(test, "late entry without pending NMI avoids all VMCS operations", idle.Arm() && idle.mock.operations == 0);
    Fixture nested;
    nested.entry.phase = NativeVmEntryPhase::Pending02;
    Check(test, "shared Resume02 tail retains Root pending without touching L1 window controls",
        nested.Arm() && nested.mock.operations == 0 && nested.mock.primary == 0x14000000 && nested.capture.pending == 1);
    Fixture inflight;
    inflight.delivery.phase = NativeNmiDeliveryPhase::Armed;
    inflight.delivery.event_id = inflight.delivery.attempts = inflight.delivery.armed_attempt = 1;
    inflight.delivery.sequence = inflight.entry.sequence = 5;
    Check(test, "late pending NMI arms a window without acknowledging an already injected attempt",
        inflight.Arm() && inflight.capture.pending == 1 && inflight.delivery.armed_attempt == 1 &&
        inflight.delivery.event_id == 1 && inflight.delivery.window_armed == 1);
    for (u32 step = 1; step <= 4; ++step) {
        Fixture failed;
        failed.mock.fail_at = step;
        Check(test, "each late VMCS failure rejects entry and retains the pending event",
            !failed.Arm() && failed.mock.operations == step && failed.capture.pending == 1 && failed.delivery.window_armed == 1 &&
            failed.mock.before_rsp == failed.mock.after_rsp);
    }
    Fixture alias;
    alias.mock.corrupt_at = 4;
    Check(test, "late arm readback rejects control aliasing", !alias.Arm() && alias.capture.pending == 1);
}
void CheckBinding(TestState& test) {
    for (u32 fault = 0; fault < 23; ++fault) {
        Fixture f;
        if (fault == 0) ++f.entry.signature;
        if (fault == 1) ++f.entry.owner;
        if (fault == 2) f.entry.action = NativeVmEntryAction::Launch02;
        if (fault == 3) f.entry.expected_vmcs = 0x3000;
        if (fault == 4) ++f.capture.signature;
        if (fault == 5) ++f.capture.idt_base;
        if (fault == 6) ++f.capture.cpu;
        if (fault == 7) f.capture.reserved_tail = 1;
        if (fault == 8) f.capture.pending = 2;
        if (fault == 9) ++f.delivery.signature;
        if (fault == 10) ++f.delivery.owner;
        if (fault == 11) ++f.delivery.frame;
        if (fault == 12) f.delivery.vmcs01 = 0x3000;
        if (fault == 13) f.delivery.window_ready = 0;
        if (fault == 14) f.delivery.primary_capability |= kNativeRootNmiWindow;
        if (fault == 15) f.delivery.pin_capability &= ~(1ULL << 37);
        if (fault == 16) f.delivery.reserved = 1;
        if (fault == 17) f.delivery.armed_attempt = 1;
        if (fault == 18) f.delivery.phase = NativeNmiDeliveryPhase::Failed;
        if (fault == 19) f.delivery.window_armed = 2;
        if (fault == 20) --f.delivery.size;
        if (fault == 21) ++f.capture.owner;
        if (fault == 22) f.entry.original_vmcs = 0x3000;
        Check(test, "late ASM rejects mismatched owner frame CPU current capabilities or dirty state before VMCS access",
            !f.Arm() && f.mock.operations == 0 && f.capture.pending != 0);
    }
}
void CheckRanges(TestState& test) {
    std::array<u64, 6> ranges{};
    HvTestRootNmiRanges(ranges.data());
    for (u32 range = 0; range < 3; ++range) {
        const u64 begin = ranges[range * 2], end = ranges[range * 2 + 1];
        for (const auto rip : {begin - 1, begin, end - 1, end}) {
            Fixture f;
            std::array<u64, 5> frame{rip, 0x10, 0x202, f.binding.frame, 0x18};
            const auto original = frame;
            u64 old_rsp = 0;
            const bool inside = rip >= begin && rip < end;
            Check(test, "late NMI uses half-open RIP ranges and hardware oldRSP without changing the IRET frame",
                HvTestRootNmiLateFrame(&f.entry, frame.data(), &old_rsp) == (inside ? 1U : 0U) &&
                frame == original && (!inside || old_rsp == f.binding.frame));
        }
    }
    for (u32 fault = 0; fault < 3; ++fault) {
        Fixture f;
        std::array<u64, 5> frame{ranges[0], 0x10, 0x202, f.binding.frame, 0x18};
        if (fault == 0) frame[1] = 0x33;
        if (fault == 1) frame[3] += 64;
        if (fault == 2) ++f.delivery.signature;
        u64 old_rsp = 0;
        Check(test, "late NMI rejects an untrusted hardware frame rather than returning to VMRESUME",
            HvTestRootNmiLateFrame(&f.entry, frame.data(), &old_rsp) == 2);
    }
    Fixture nested;
    nested.entry.phase = NativeVmEntryPhase::Pending02;
    std::array<u64, 5> frame{ranges[2], 0x10, 0x202, nested.binding.frame, 0x18};
    u64 old_rsp = 0;
    Check(test, "shared Resume02 code participates in late NMI frame validation before its own arm protocol",
        HvTestRootNmiLateFrame(&nested.entry, frame.data(), &old_rsp) == 1 && old_rsp == nested.binding.frame);
}
void CheckLateClear(TestState& test) {
    Fixture f;
    f.capture.pending = 0;
    f.delivery.window_armed = 1;
    f.mock.primary |= kNativeRootNmiWindow;
    ClearOps ops{f};
    const auto prepared = PrepareNativeNmiWindow(ops, f.delivery, f.binding);
    Check(test, "a root NMI arriving during C++ clear remains pending for the final ASM arm",
        prepared == NativeNmiDeliveryResult::Idle && f.capture.pending == 1 && ops.claims == 0 &&
        f.delivery.window_armed == 0 && (f.mock.primary & kNativeRootNmiWindow) == 0 &&
        f.Arm() && f.delivery.window_armed == 1 && (f.mock.primary & kNativeRootNmiWindow) != 0 &&
        f.capture.pending == 1 && f.delivery.armed_attempt == 0);
}
void CheckRegisters(TestState& test) {
    std::array<u64, 15> input{}, output{};
    for (u64 index = 0; index < input.size(); ++index) input[index] = 0x123456789AB00000ULL | index;
    for (u32 failure = 0; failure <= 4; ++failure) {
        Fixture f;
        f.mock.fail_at = failure;
        const bool armed = HvTestRootNmiRegisters(&f.entry, f.binding.vmcs01, f.binding.frame,
            &f.mock, input.data(), output.data());
        Check(test, "production NMI GPR save and restore preserve all fifteen registers across the shared arm",
            armed == (failure == 0) && input == output && f.capture.pending == 1);
    }
}
}  // namespace
void RunNativeNmiWindowContract(TestState& test) {
    CheckCapability(test);
    CheckArm(test);
    CheckBinding(test);
    CheckRanges(test);
    CheckLateClear(test);
    CheckRegisters(test);
}
}  // namespace knhv_tests
