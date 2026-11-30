#include "test_support.h"
#include "native_nmi_injection_fixture.h"

namespace knhv_tests {
namespace {
using namespace knhv;
using nmi_injection_tests::InjectionFixture;

void CheckAckPrefixes(TestState& test) {
    for (u32 pending = 0; pending <= 1; ++pending) for (u32 prefix = 0; prefix < 4; ++prefix) {
        InjectionFixture f;
        f.ArmedFixture(); f.pending = pending;
        auto hw = f.Hardware();
        if (prefix != 0) f.kick.phase = NativeNmiKickPhase::AckArmed;
        if (prefix >= 2) hw.timer = 0;
        if (prefix == 3) hw.pin |= kNativeNmiTimer;
        Check(test, "late ACK handles pending zero or one and every legal timer prefix without a second claim",
            f.ready && HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw) && hw.operations == 9 &&
            hw.pin == 0x56 && hw.timer == 0 && hw.entry_event == 0x80000202U && hw.blocking == 8 &&
            f.kick.phase == NativeNmiKickPhase::AckArmed && f.kick.virtual_pin == 0x16 &&
            f.injection.phase == NativeNmiInjectionPhase::Armed && f.injection.origin_capture == 1 &&
            f.pending == pending && f.claims == 0 && hw.control_after == reinterpret_cast<u64>(&f.entry) &&
            hw.current_after == f.current && hw.before_rsp == hw.after_rsp);
    }
}

void CheckAckOperations(TestState& test) {
    for (u32 operation = 1; operation <= 9; ++operation) {
        InjectionFixture f;
        f.ArmedFixture(); auto hw = f.Hardware(); hw.fail_at = operation;
        Check(test, "each of nine late ACK VMCS failures prevents entry and retains the inflight event",
            !HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw) && hw.operations == operation &&
            f.injection.origin_capture == 1 && f.injection.phase == NativeNmiInjectionPhase::Armed &&
            f.pending == 0 && !f.Release() && hw.before_rsp == hw.after_rsp);
        InjectionFixture interrupted;
        interrupted.ArmedFixture(); auto shared = interrupted.Hardware(); shared.interrupt_at = operation;
        Check(test, "a later handler completes the same ACK OR and preserves a newly pending event",
            HvTestNestedNmiArm(&interrupted.entry, interrupted.current, interrupted.binding.frame, &shared) &&
            shared.pin == 0x56 && shared.timer == 0 && shared.blocking == 8 && shared.entry_event == 0x80000202U &&
            interrupted.kick.phase == NativeNmiKickPhase::AckArmed && interrupted.capture.received == 1 &&
            interrupted.pending == 1 && interrupted.claims == 0 && interrupted.injection.origin_capture == 1);
    }
    for (u32 operation : {1U, 2U, 4U, 5U, 7U, 9U}) {
        InjectionFixture f;
        f.ArmedFixture(); auto hw = f.Hardware(); hw.corrupt_at = operation;
        Check(test, "late ACK rejects contradictory event blocking timer and control readbacks",
            !HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw) && f.injection.origin_capture == 1 && f.pending == 0);
    }
    for (u32 failure = 0; failure <= 9; ++failure) {
        InjectionFixture f;
        f.ArmedFixture(); auto hw = f.Hardware(); hw.fail_at = failure;
        std::array<u64, 15> input{}, output{};
        for (u32 index = 0; index < input.size(); ++index) input[index] = 0xABCD000000001000ULL + index;
        const bool result = HvTestNestedNmiRegisters(&f.entry, f.current, f.binding.frame, &hw, input.data(), output.data());
        Check(test, "ACK success and all nine failure points preserve every saved GPR",
            result == (failure == 0) && input == output && f.injection.origin_capture == 1 && f.pending == 0);
    }
}

void CheckAckMetadata(TestState& test) {
    for (u32 fault = 0; fault < 38; ++fault) {
        InjectionFixture f;
        f.ArmedFixture(); auto hw = f.Hardware();
        u64 current = f.current, frame = f.binding.frame;
        if (fault == 0) ++f.injection.signature;
        if (fault == 1) --f.injection.size;
        if (fault == 2) ++f.injection.version;
        if (fault == 3) f.injection.binding.owner += 8;
        if (fault == 4) f.injection.binding.idt += 8;
        if (fault == 5) f.injection.binding.frame += 64;
        if (fault == 6) f.injection.binding.vmcs01 = 0x6000;
        if (fault == 7) f.injection.binding.vmcs02 = 0x7000;
        if (fault == 8) ++f.injection.binding.epoch;
        if (fault == 9) ++f.injection.binding.sequence;
        if (fault == 10) ++f.injection.binding.generation;
        if (fault == 11) ++f.injection.binding.cpu;
        if (fault == 12) ++f.injection.binding.model_generation;
        if (fault == 13) f.injection.reserved0 = 1;
        if (fault == 14) f.injection.reserved[0] = 1;
        if (fault == 15) f.injection.reserved[1] = 1;
        if (fault == 16) f.injection.origin_capture = 0;
        if (fault == 17) f.injection.last_capture = 2;
        if (fault == 18) f.kick.last_capture = 2;
        if (fault == 19) f.entry.action = NativeVmEntryAction::Launch02;
        if (fault == 20) f.entry.expected_vmcs = f.binding.vmcs01;
        if (fault == 21) hw.entry_event = 0;
        if (fault == 22) hw.entry_event = 0x80000306;
        if (fault == 23) hw.blocking = 0;
        if (fault == 24) hw.blocking = 9;
        if (fault == 25) hw.activity = 3;
        if (fault == 26) hw.entry_event |= 1ULL << 32;
        if (fault == 27) hw.blocking |= 1ULL << 32;
        if (fault == 28) hw.pin |= kNativeNmiTimer;
        if (fault == 29) f.kick.phase = NativeNmiKickPhase::TimerBoundary;
        if (fault == 30) f.injection.phase = NativeNmiInjectionPhase::Claimed;
        if (fault == 31) f.injection.phase = NativeNmiInjectionPhase::Failed;
        if (fault == 32) f.pending = 2;
        if (fault == 33) ++f.entry.sequence;
        if (fault == 34) current = 0x5000;
        if (fault == 35) frame += 64;
        if (fault == 36) f.injection.phase = NativeNmiInjectionPhase::TransferPending;
        if (fault == 37) f.injection.phase = NativeNmiInjectionPhase::Transferred;
        const auto pending = f.pending;
        Check(test, "late ACK rejects stale bindings source serials invalid fields and terminal records",
            !HvTestNestedNmiArm(&f.entry, current, frame, &hw) && f.pending == pending && f.claims == 0 &&
            (fault > 20 && fault < 29 ? true : hw.operations == 0), std::to_string(fault));
    }
}

void CheckN0LateUnblocking(TestState& test) {
    for (u64 blocking : {1ULL, 2ULL, 8ULL, 9ULL, 10ULL}) {
        InjectionFixture f;
        auto hw = f.Hardware(); hw.blocking = blocking;
        Check(test, "late N0 waits on STI MOVSS or real blocking with owned MTF rather than clearing guest state",
            HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw) && hw.operations == 8 &&
            hw.primary == 0x1C000000 && hw.pin == 0x16 && hw.timer == 99 && hw.blocking == blocking &&
            f.kick.phase == NativeNmiKickPhase::Stepping && f.pending == 1);
    }
    for (u32 mode = 0; mode < 2; ++mode) {
        InjectionFixture f;
        auto hw = f.Hardware(); hw.blocking = 8;
        if (mode == 0) { f.kick.physical_primary = 0x1C000000; hw.primary = f.kick.physical_primary; }
        if (mode == 1) hw.entry_event = 0x80000700;
        Check(test, "late N0 leaves original MTF and pending-MTF requests owned by L1",
            HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw) && f.kick.phase == NativeNmiKickPhase::Idle &&
            f.pending == 1 && hw.pin == 0x16 && hw.timer == 99);
    }
}

void CheckSharedTimerAck(TestState& test) {
    for (const bool l1_mtf : {false, true}) for (u32 prefix = 0; prefix < 3; ++prefix) {
        InjectionFixture f; f.ArmedFixture();
        const u32 primary = l1_mtf ? 0x1C000000U : 0x14000000U;
        const bool configured = ConfigureNativeNmiKick(f.kick, f.binding, 0x56, 0x400200,
            (0x7EULL << 32) | 0x16, 0xFFFFFFFF00000000ULL, 0x200) &&
            ConfigureNativeNmiStep(f.kick, f.binding, primary, 0xFFFFFFFF00000000ULL);
        f.kick.last_capture = 1;
        auto hw = f.Hardware(); hw.pin = 0x56; hw.exit = 0x400200; hw.primary = primary;
        if (!l1_mtf && prefix != 0) f.kick.phase = NativeNmiKickPhase::MtfAckArmed;
        if (!l1_mtf && prefix == 2) {
            f.kick.mtf_fence = 2; f.kick.displaced_event = 0x80000202U; hw.primary |= kNativeNmiMonitorTrap;
        }
        Check(test, "shared timer ACK retains NMI vectoring and the L1 counter while respecting original MTF ownership",
            configured && HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw) &&
            hw.pin == 0x56 && hw.exit == 0x400200 && hw.timer == 99 && hw.timer_reads == 0 && hw.timer_writes == 0 &&
            hw.entry_event == 0x80000202U && hw.blocking == 8 && f.pending == 0 && f.claims == 0 &&
            f.kick.phase == (l1_mtf ? NativeNmiKickPhase::Idle : NativeNmiKickPhase::MtfAckArmed) &&
            f.kick.mtf_fence == (l1_mtf ? 0U : 2U) && hw.primary == 0x1C000000U);
    }
    for (u32 failure = 0; failure <= 8; ++failure) {
        InjectionFixture f; f.ArmedFixture();
        const bool configured = ConfigureNativeNmiKick(f.kick, f.binding, 0x56, 0x400200,
            (0x7EULL << 32) | 0x16, 0xFFFFFFFF00000000ULL, 0x200);
        f.kick.last_capture = 1;
        auto hw = f.Hardware(); hw.pin = 0x56; hw.exit = 0x400200; hw.fail_at = failure;
        std::array<u64, 15> input{}, output{};
        for (u32 index = 0; index < input.size(); ++index) input[index] = 0x1234567800000000ULL + index;
        const bool armed = HvTestNestedNmiRegisters(&f.entry, f.current, f.binding.frame, &hw, input.data(), output.data());
        Check(test, "shared timer ACK success and every VMCS failure preserve all GPRs and the inflight NMI",
            configured && armed == (failure == 0) && input == output &&
            hw.operations == (failure == 0 ? 8U : failure) && hw.timer == 99 && hw.timer_reads == 0 && hw.timer_writes == 0 &&
            hw.entry_event == 0x80000202U && f.injection.origin_capture == 1 && f.pending == 0);
    }
    for (u32 operation = 1; operation <= 8; ++operation) {
        InjectionFixture f; f.ArmedFixture();
        const bool configured = ConfigureNativeNmiKick(f.kick, f.binding, 0x56, 0x400200,
            (0x7EULL << 32) | 0x16, 0xFFFFFFFF00000000ULL, 0x200);
        f.kick.last_capture = 1;
        auto hw = f.Hardware(); hw.pin = 0x56; hw.exit = 0x400200; hw.interrupt_at = operation;
        Check(test, "actual ACK reentry preserves the L1 timer and an NMI arriving after the first injection claim",
            configured && HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw) &&
            hw.nested_calls == 1 && hw.nested_failures == 0 && hw.timer == 99 && hw.timer_writes == 0 &&
            hw.entry_event == 0x80000202U && f.kick.phase == NativeNmiKickPhase::MtfAckArmed &&
            f.pending == 1 && f.capture.received == 1 && f.claims == 0 && f.injection.origin_capture == 1);
    }
    for (const u32 activity : {2U, 3U}) {
        InjectionFixture f; f.ArmedFixture();
        const bool configured = ConfigureNativeNmiKick(f.kick, f.binding, 0x56, 0x400200,
            (0x7EULL << 32) | 0x16, 0xFFFFFFFF00000000ULL, 0x200);
        f.kick.last_capture = 1;
        auto hw = f.Hardware(); hw.pin = 0x56; hw.exit = 0x400200; hw.activity = activity;
        const bool armed = HvTestNestedNmiArm(&f.entry, f.current, f.binding.frame, &hw);
        Check(test, "shared timer ACK permits legal shutdown NMI vectoring and rejects wait-for-SIPI",
            configured && armed == (activity == 2) && hw.entry_event == 0x80000202U &&
            hw.timer == 99 && hw.timer_reads == 0 && hw.timer_writes == 0 && f.pending == 0 &&
            f.injection.phase == NativeNmiInjectionPhase::Armed);
    }
}
}  // namespace
void RunNativeNmiInjectionAsmContract(TestState& test) {
    CheckAckPrefixes(test); CheckAckOperations(test); CheckAckMetadata(test); CheckN0LateUnblocking(test);
    CheckSharedTimerAck(test);
}
}  // namespace knhv_tests
