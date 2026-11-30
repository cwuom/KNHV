#include "test_support.h"
#include "knhv_native_nmi_kick.h"
#include "native_nmi_kick_asm_fixture.h"
#include <array>

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kPinCaps = (0x7EULL << 32) | 0x16U;
constexpr u64 kExitCaps = 0xFFFFFFFF00000000ULL;
struct Fixture {
    alignas(4096) std::array<u8, kNativeHostIdtBytes> idt{};
    NativeVmEntryControl& entry;
    NativeRootNmiControl& capture;
    NativeNmiDelivery& delivery;
    NativeNmiKick& kick;
    NativeNmiKickBinding binding;
    NativeNmiKickHardware hw;
    u64 current = 0x3000;
    u32 cpp_calls = 0, claims = 0;
    explicit Fixture(u64 pin_caps = kPinCaps) : entry(*new (idt.data() + kNativeVmEntryOffset) NativeVmEntryControl{}),
        capture(*new (idt.data() + kNativeRootNmiOffset) NativeRootNmiControl{}),
        delivery(*new (idt.data() + kNativeNmiDeliveryOffset) NativeNmiDelivery{}),
        kick(*new (idt.data() + kNativeNmiKickOffset) NativeNmiKick{}),
        binding{0x8000, reinterpret_cast<u64>(idt.data()), 0x4000, 0x2000, 0x3000, 7, 11, 13, 3, 17} {
        InitializeNativeVmEntryControl(entry, binding.owner, binding.vmcs01);
        InitializeNativeRootNmiControl(capture, binding.owner, binding.idt, binding.cpu);
        InitializeNativeNmiDelivery(delivery, {binding.owner, binding.idt, binding.vmcs01, binding.frame, binding.cpu, 0});
        SealNativeNmiWindowCapabilities(delivery, {binding.owner, binding.idt, binding.vmcs01, binding.frame, binding.cpu, 0},
            pin_caps, 0xFFFFFFFF00000000ULL);
        InitializeNativeNmiKick(kick, binding);
        ConfigureNativeNmiKick(kick, binding, 0x1E, 0x3FFFF, pin_caps, kExitCaps);
        ArmNativeVmEntryControl(entry, binding.vmcs02, binding.vmcs02, binding.sequence, false);
        capture.pending = 1;
        hw.kick_address = reinterpret_cast<u64>(&kick);
        hw.capture_address = reinterpret_cast<u64>(&capture);
    }
    bool Arm() { return HvTestNestedNmiArm(&entry, current, binding.frame, &hw); }
    bool Identity() const {
        return entry.phase == NativeVmEntryPhase::Pending02 && IsNativeVmEntryControlValid(entry, binding.owner, current);
    }
    u64 Pending() const { return capture.pending; }
    u64 Claim() { ++claims; const auto pending = capture.pending; capture.pending = 0; return pending; }
    bool ReadCurrent(u64& value) { ++cpp_calls; value = current; return true; }
    u64* Field(u32 field) {
        switch (field) {
            case kVmcsFieldPinControls: return &hw.pin;
            case kVmcsFieldPrimaryControls: return &hw.primary;
            case kVmcsFieldExitControls: return &hw.exit;
            case kVmcsFieldGuestInterruptibilityInfo: return &hw.blocking;
            case kVmcsFieldGuestActivityState: return &hw.activity;
            case kNativeNmiTimerField: return &hw.timer;
            default: return nullptr;
        }
    }
    bool Read(u32 field, u64& value) { ++cpp_calls; const auto* stored = Field(field); if (stored == nullptr) return false; value = *stored; return true; }
    bool Write(u32 field, u64 value) { ++cpp_calls; auto* stored = Field(field); if (stored == nullptr) return false; *stored = value; return true; }
    bool Release() const {
        return CanReleaseNativeRootNmiControl(capture, binding.owner, binding.idt, binding.cpu) &&
            CanReleaseNativeNmiKick(kick, binding);
    }
};
void CheckArming(TestState& test) {
    for (const bool ack : {false, true}) {
        Fixture f{(0x7FULL << 32) | 0x16U};
        f.kick.virtual_pin = f.kick.physical_pin = 0x1F;
        const u32 physical_exit = (0x3FFFFU & ~(1U << 15)) | (ack ? 1U << 15 : 0);
        f.kick.physical_exit = physical_exit;
        f.hw.exit = physical_exit;
        f.hw.pin = 0x1F;
        Check(test, "shared VM-entry assembly retains external IRQ ACK while arming a late NMI",
            f.Arm() && f.hw.pin == 0x5F && f.hw.timer == 0 && f.hw.exit == f.kick.physical_exit &&
            f.kick.phase == NativeNmiKickPhase::Armed && f.capture.pending == 1 && f.claims == 0 &&
            f.hw.before_rsp == f.hw.after_rsp);
    }
    for (const bool resume : {false, true}) {
        Fixture f;
        if (resume) ResumeNativeVmEntryControl(f.entry, f.current, f.binding.sequence, true);
        const auto sequence = f.entry.sequence;
        Check(test, "late Launch02 and Resume02 arm only the owned timer and preserve every event and binding field",
            f.Arm() && f.hw.operations == 8 && f.hw.pin == 0x5E && f.hw.timer == 0 && f.hw.exit == 0x3FFFF &&
            f.hw.primary == 0x14000000 && f.kick.phase == NativeNmiKickPhase::Armed &&
            f.kick.virtual_pin == 0x1E && f.kick.physical_pin == 0x1E && f.kick.physical_exit == 0x3FFFF &&
            f.kick.binding.cpu == 3 && f.kick.binding.model_generation == 17 && f.entry.sequence == sequence &&
            f.kick.last_capture == 0 && f.kick.claimed_capture == 0 && f.capture.pending == 1 && !f.Release() &&
            f.hw.control_after == reinterpret_cast<u64>(&f.entry) && f.hw.current_after == f.current &&
            f.hw.before_rsp == f.hw.after_rsp);
    }
    for (u32 prefix = 0; prefix < 3; ++prefix) {
        Fixture f;
        f.kick.phase = NativeNmiKickPhase::Armed;
        if (prefix >= 1) f.hw.timer = 0;
        if (prefix == 2) f.hw.pin |= kNativeNmiTimer;
        Check(test, "late handler completes each legal published-arm prefix without claiming or clearing pending",
            f.Arm() && f.hw.pin == 0x5E && f.hw.timer == 0 && f.kick.phase == NativeNmiKickPhase::Armed &&
            f.capture.pending == 1 && f.kick.claimed_capture == 0);
    }
    Fixture idle;
    idle.capture.pending = 0;
    Check(test, "late entry without NMI adds no VMCS instruction", idle.Arm() && idle.hw.operations == 0 && idle.hw.timer == 99);
    Fixture root;
    root.entry.expected_vmcs = root.current = root.binding.vmcs01;
    root.entry.action = NativeVmEntryAction::Resume01;
    root.entry.phase = NativeVmEntryPhase::Root01;
    root.hw.pin = 0x3E;
    Check(test, "the shared chain keeps Root01 window delivery independent of the nested timer",
        root.Arm() && (root.hw.primary & kNativeRootNmiWindow) != 0 && root.hw.timer == 99 &&
        root.kick.phase == NativeNmiKickPhase::Idle && root.delivery.window_armed == 1 && root.capture.pending == 1);
}
void CheckDeferred(TestState& test) {
    for (u32 scenario = 0; scenario < 5; ++scenario) {
        Fixture f;
        if (scenario == 0) f.kick.virtual_pin = f.kick.physical_pin = 0x16;
        if (scenario == 1) f.hw.blocking = 1;
        if (scenario == 2) f.hw.blocking = 2;
        if (scenario == 3) f.hw.blocking = 8;
        if (scenario == 4) f.hw.activity = 3;
        f.hw.pin = f.kick.physical_pin;
        if (scenario == 0) {
            Check(test, "late N0 wake arms only the owned timer and retains the event for its injection path",
                f.Arm() && f.kick.phase == NativeNmiKickPhase::Armed && f.capture.pending == 1 && f.hw.pin == 0x56 && f.hw.timer == 0);
            continue;
        }
        Check(test, "late Deferred modes keep the event and do not create an invalid synthetic boundary",
            f.Arm() && f.kick.phase == NativeNmiKickPhase::Idle && f.capture.pending == 1 && f.hw.timer == 99 &&
            (f.hw.pin & kNativeNmiTimer) == 0);
    }
    Fixture virtual_block;
    virtual_block.kick.virtual_pin = virtual_block.kick.physical_pin = 0x3E;
    virtual_block.hw.pin = 0x3E;
    virtual_block.hw.blocking = 8;
    Check(test, "virtual blocking is not physical NMI blocking in late02",
        virtual_block.Arm() && virtual_block.hw.pin == 0x7E && virtual_block.kick.phase == NativeNmiKickPhase::Armed);
}
void CheckFailures(TestState& test) {
    for (u32 operation = 1; operation <= 8; ++operation) {
        Fixture f;
        f.hw.fail_at = operation;
        Check(test, "every late VMCS failure rejects entry without discarding the event or changing the stack",
            !f.Arm() && f.hw.operations == operation && f.capture.pending == 1 && !f.Release() &&
            f.hw.before_rsp == f.hw.after_rsp);
    }
    for (const u32 operation : {1U, 2U, 6U, 8U}) {
        Fixture f;
        f.hw.corrupt_at = operation;
        Check(test, "late control and timer readback contradictions cannot authorize entry", !f.Arm() && f.capture.pending == 1);
    }
    Fixture unknown;
    unknown.hw.pin |= kNativeNmiTimer;
    Check(test, "a timer enabled without an arm record cannot be adopted silently", !unknown.Arm() && unknown.capture.pending == 1);
}
void CheckMetadata(TestState& test) {
    for (u32 fault = 0; fault < 40; ++fault) {
        Fixture f;
        if (fault == 0) ++f.entry.owner;
        if (fault == 1) f.entry.expected_vmcs = 0x5000;
        if (fault == 2) f.entry.original_vmcs = f.binding.vmcs02;
        if (fault == 3) ++f.entry.sequence;
        if (fault == 4) f.entry.action = NativeVmEntryAction::Park02;
        if (fault == 5) ++f.capture.signature;
        if (fault == 6) ++f.capture.idt_base;
        if (fault == 7) ++f.capture.cpu;
        if (fault == 8) f.capture.reserved = 1;
        if (fault == 9) f.capture.pending = 2;
        if (fault == 10) ++f.delivery.signature;
        if (fault == 11) f.delivery.frame += 64;
        if (fault == 12) ++f.delivery.owner;
        if (fault == 13) f.delivery.vmcs01 = 0x5000;
        if (fault == 14) ++f.delivery.cpu;
        if (fault == 15) f.delivery.phase = NativeNmiDeliveryPhase::Armed;
        if (fault == 16) f.delivery.armed_attempt = 1;
        if (fault == 17) ++f.kick.signature;
        if (fault == 18) --f.kick.size;
        if (fault == 19) ++f.kick.version;
        if (fault == 20) ++f.kick.binding.owner;
        if (fault == 21) ++f.kick.binding.idt;
        if (fault == 22) f.kick.binding.frame += 64;
        if (fault == 23) f.kick.binding.vmcs01 = 0x5000;
        if (fault == 24) f.kick.binding.vmcs02 = 0x5000;
        if (fault == 25) f.kick.binding.epoch = 0;
        if (fault == 26) ++f.kick.binding.sequence;
        if (fault == 27) f.kick.binding.generation = 0;
        if (fault == 28) ++f.kick.binding.cpu;
        if (fault == 29) f.kick.phase = NativeNmiKickPhase::Claimed;
        if (fault == 30) f.kick.claimed_capture = 1;
        if (fault == 31) f.kick.reserved[3] = 1;
        if (fault == 32) f.kick.virtual_pin = 0x3E;
        if (fault == 33) f.kick.physical_exit |= kNativeNmiSaveTimer;
        if (fault == 34) f.kick.pin_capability &= ~(1ULL << 38);
        if (fault == 35) f.kick.pin_capability |= kNativeNmiTimer;
        if (fault == 36) f.kick.exit_capability |= kNativeNmiSaveTimer;
        if (fault == 37) f.kick.pin_capability |= 0x80;
        if (fault == 38) f.delivery.reserved = 1;
        if (fault == 39) f.delivery.window_armed = 2;
        Check(test, "late02 rejects broken bindings capabilities phases and adjacent fields before VMCS access",
            !f.Arm() && f.hw.operations == 0 && f.capture.pending != 0);
    }
}
void CheckInterleavingsAndRegisters(TestState& test) {
    for (u32 operation = 1; operation <= 8; ++operation) {
        Fixture f;
        f.hw.interrupt_at = operation;
        Check(test, "a completed later handler cannot have its timer or pin arm overwritten by an older prefix",
            f.Arm() && f.hw.pin == 0x5E && f.hw.timer == 0 && f.kick.phase == NativeNmiKickPhase::Armed &&
            f.capture.pending == 1 && f.capture.received == 1 && f.kick.claimed_capture == 0);
    }
    std::array<u64, 15> input{}, output{};
    for (u64 index = 0; index < input.size(); ++index) input[index] = 0x123456789AB00000ULL | index;
    for (u32 failure = 0; failure <= 8; ++failure) {
        Fixture f;
        f.hw.fail_at = failure;
        const bool result = HvTestNestedNmiRegisters(&f.entry, f.current, f.binding.frame, &f.hw, input.data(), output.data());
        Check(test, "nested late service preserves all fifteen interrupted GPRs on success and every backend failure",
            result == (failure == 0) && input == output && f.capture.pending == 1);
    }
}
void CheckCppBridge(TestState& test) {
    for (const bool already_armed : {false, true}) {
        Fixture f;
        f.capture.pending = already_armed ? 1 : 0;
        const auto prepared = PrepareNativeNmiKick(f, f.kick, f.binding);
        const bool initial = prepared == (already_armed ? NativeNmiKickResult::Armed : NativeNmiKickResult::Idle);
        const bool fast = already_armed || f.cpp_calls == 0;
        f.capture.pending = 1;
        const bool armed = f.Arm();
        NativeVmexitCapture physical{}, projected{};
        physical.status = NativeVmexitStatus::Success;
        physical.raw_reason = 52;
        physical.metadata.Put(kVmcsFieldExitReason, 52);
        physical.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0);
        physical.guest.Put(kVmcsFieldGuestInterruptibilityInfo, 0);
        physical.guest.Put(kVmcsFieldGuestActivityState, 0);
        physical.guest.Put(kVmcsFieldGuestRip, 0x1000);
        Check(test, "real C++ preparation and observation share the ASM timer state without duplicate claim or source replacement",
            initial && fast && armed && ObserveNativeNmiKick(f, f.kick, f.binding, physical, 1) == NativeNmiKickResult::Reflect &&
            f.hw.pin == 0x1E && f.claims == 1 && f.capture.pending == 0 &&
            BuildNativeNmiKickReflection(f.kick, f.binding, physical, 1, projected) && physical.raw_reason == 52 && projected.raw_reason == 0);
    }
}
}  // namespace
void RunNativeNmiKickAsmContract(TestState& test) {
    CheckArming(test); CheckDeferred(test); CheckFailures(test); CheckMetadata(test);
    CheckInterleavingsAndRegisters(test); CheckCppBridge(test);
}
}  // namespace knhv_tests
