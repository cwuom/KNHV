#include "test_support.h"
#include "knhv_native_l2_continue.h"
#include "knhv_native_vm_entry.h"

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr u64 kRf = 1U << 16;

struct ContinueFixture {
    NativeVmexitCapture capture{};
    NativeVmcs02Plan initial{};
    NativeVmcsImage runtime{};
    NativeContinuePlan plan{};
    NativeContinueInput input{&capture, &initial, &runtime, {0xFFFFFFFF11223344ULL, 0xFFFFFFFF55667788ULL,
        0x100000DA0ULL, 0x100}, 0, 0x900, 0x900, true};

    ContinueFixture() {
        capture.status = NativeVmexitStatus::Success;
        capture.raw_reason = 31;
        capture.metadata.Put(kVmcsFieldExitReason, 31);
        capture.metadata.Put(kVmcsFieldVmExitInstructionLength, 2);
        capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0);
        capture.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0);
        capture.guest.Put(kVmcsFieldGuestRip, 0x1000);
        capture.guest.Put(kVmcsFieldGuestRflags, kRf | 0x202);
        capture.guest.Put(kVmcsFieldGuestInterruptibilityInfo, 0xA);
        capture.guest.Put(kVmcsFieldGuestCr0, 0x80010031);
        capture.guest.Put(kVmcsFieldGuestPendingDebugExceptions, 0);
        capture.guest.Put(kVmcsFieldGuestActivityState, 0);
        capture.guest.Put(kVmcsFieldGuestCsArBytes, 0xA09B);
        capture.guest.Put(kVmcsFieldGuestSsArBytes, 0xC093);
        capture.guest.Put(kVmcsFieldGuestEfer, 0xD01);
        capture.guest.Put(kVmcsFieldGuestDebugctl, 0);
        runtime.Put(kVmcsFieldEntryControls, (1U << 9) | (1U << 20));
        runtime.Put(kVmcsFieldExitControls, 1U << 9);
    }
    NativeContinueStatus Build() { return BuildNativeContinuePlan(input, plan); }
    bool Has(u32 field, u64 expected, bool context = false) const {
        u64 value = 0;
        return (context ? plan.context : plan.writes).Get(field, value) && value == expected;
    }
    void Write(u64 value) {
        capture.raw_reason = 32;
        capture.metadata.Put(kVmcsFieldExitReason, 32);
        input.registers.rax = 0xFFFFFFFF00000000ULL | static_cast<u32>(value);
        input.registers.rdx = 0xFFFFFFFF00000000ULL | static_cast<u32>(value >> 32);
    }
};

void CheckMsrs(TestState& state) {
    ContinueFixture read;
    Check(state, "native L0-only RDMSR reads the live guest XSS and retires only that instruction",
        read.Build() == NativeContinueStatus::Success && read.plan.action == NativeContinueAction::Resume02 &&
        read.plan.registers.rax == 0x100 && read.plan.registers.rdx == 0 && read.plan.registers.xss == 0x100 &&
        read.Has(kVmcsFieldGuestRip, 0x1002) && read.Has(kVmcsFieldGuestRflags, 0x202) &&
        read.Has(kVmcsFieldGuestInterruptibilityInfo, 8) && read.Has(kVmcsFieldVmentryIntrInfo, 0));
    ContinueFixture write;
    write.Write(0x900);
    Check(state, "native L0-only WRMSR ignores upper GPR halves and keeps unrelated register contents",
        write.Build() == NativeContinueStatus::Success && write.plan.registers.xss == 0x900 &&
        write.plan.registers.rax == write.input.registers.rax && write.plan.registers.rdx == write.input.registers.rdx);
    ContinueFixture invalid;
    invalid.Write(1);
    Check(state, "native reserved XSS bits inject GP0 at the faulting RIP with RF set",
        invalid.Build() == NativeContinueStatus::Success && invalid.Has(kVmcsFieldGuestRip, 0x1000) &&
        invalid.Has(kVmcsFieldGuestRflags, kRf | 0x202) && invalid.Has(kVmcsFieldVmentryIntrInfo, 0x80000B0D) &&
        invalid.Has(kVmcsFieldVmentryExceptionErrorCode, 0) && invalid.Has(kVmcsFieldVmentryInstructionLength, 0) &&
        invalid.plan.registers.xss == 0x100);
    ContinueFixture absent;
    absent.input.xss_available = false;
    absent.Write(0);
    Check(state, "native absent architectural XSS support does not make a zero write legal",
        absent.Build() == NativeContinueStatus::Success && absent.Has(kVmcsFieldVmentryIntrInfo, 0x80000B0D));
    ContinueFixture frame;
    frame.input.xss_frame_mask = 0x100;
    frame.Write(0x800);
    Check(state, "native architecturally valid XSS outside the preservation frame is not a fabricated GP",
        frame.Build() == NativeContinueStatus::UnsupportedState && frame.plan.writes.count == 0);
    ContinueFixture cpl;
    cpl.capture.guest.Put(kVmcsFieldGuestSsArBytes, 0xC0F3);
    Check(state, "native MSR privilege comes from the live SS DPL",
        cpl.Build() == NativeContinueStatus::Success && cpl.Has(kVmcsFieldVmentryIntrInfo, 0x80000B0D));
}

void CheckDebugAndModes(TestState& state) {
    ContinueFixture single_step;
    single_step.capture.guest.Put(kVmcsFieldGuestRflags, 0x302);
    single_step.capture.guest.Put(kVmcsFieldGuestPendingDebugExceptions, 0x1001);
    single_step.initial.virtual_primary = 1U << 27;
    Check(state, "native retired MSR preserves pending matches and arms hardware TF and pending MTF before the next instruction",
        single_step.Build() == NativeContinueStatus::Success &&
        single_step.Has(kVmcsFieldGuestPendingDebugExceptions, 0x5001) &&
        single_step.Has(kVmcsFieldVmentryIntrInfo, 0x80000700));
    ContinueFixture branch;
    branch.capture.guest.Put(kVmcsFieldGuestRflags, 0x302);
    branch.capture.guest.Put(kVmcsFieldGuestDebugctl, 1U << 1);
    Check(state, "native branch-step mode does not invent a single-step trap for a nonbranch MSR instruction",
        branch.Build() == NativeContinueStatus::Success && branch.Has(kVmcsFieldGuestPendingDebugExceptions, 0));
    ContinueFixture bs_only;
    bs_only.capture.guest.Put(kVmcsFieldGuestRflags, 0x302);
    Check(state, "native TF can resume with only BS without an invented enabled-breakpoint bit",
        bs_only.Build() == NativeContinueStatus::Success && bs_only.Has(kVmcsFieldGuestPendingDebugExceptions, 0x4000));
    ContinueFixture compat;
    compat.capture.guest.Put(kVmcsFieldGuestCsArBytes, 0xC09B);
    compat.capture.guest.Put(kVmcsFieldGuestRip, 0xFFFFFFFE);
    Check(state, "native compatibility-mode MSR retirement wraps EIP at 32 bits",
        compat.Build() == NativeContinueStatus::Success && compat.Has(kVmcsFieldGuestRip, 0));
    ContinueFixture legacy;
    legacy.capture.guest.Put(kVmcsFieldGuestCsArBytes, 0x009B);
    legacy.capture.guest.Put(kVmcsFieldGuestEfer, 0);
    legacy.capture.guest.Put(kVmcsFieldGuestRip, 0xFFFE);
    Check(state, "native sequential retirement in 16-bit code keeps EIP for subsequent fetch limit checks",
        legacy.Build() == NativeContinueStatus::Success && legacy.Has(kVmcsFieldGuestRip, 0x10000));
    ContinueFixture perf;
    perf.runtime.Put(kVmcsFieldEntryControls, (1U << 9) | (1U << 13));
    Check(state, "native continue marks physical PERF entry loads for live preservation",
        perf.Build() == NativeContinueStatus::Success && perf.plan.refresh_perf);
    ContinueFixture mode;
    mode.capture.guest.Put(kVmcsFieldGuestEfer, 0);
    Check(state, "native internal reentry follows live EFER mode even when the original physical entry was IA32e",
        mode.Build() == NativeContinueStatus::Success && mode.Has(kVmcsFieldEntryControls, 1U << 20));
}

void CheckExceptions(TestState& state) {
    ContinueFixture blocked;
    blocked.Write(1);
    blocked.capture.guest.Put(kVmcsFieldGuestRflags, 0x302);
    Check(state, "native injected GP satisfies blocked TF entry checks before hardware discards pending debug",
        blocked.Build() == NativeContinueStatus::Success && blocked.Has(kVmcsFieldGuestPendingDebugExceptions, 0x4000));
    ContinueFixture intercepted_pending;
    intercepted_pending.Write(1);
    intercepted_pending.input.exception_bitmap = 1U << 13;
    intercepted_pending.capture.guest.Put(kVmcsFieldGuestPendingDebugExceptions, 0x1001);
    Check(state, "native GP intercepted before delivery preserves original MOVSS pending matches",
        intercepted_pending.Build() == NativeContinueStatus::Success &&
        intercepted_pending.Has(kVmcsFieldGuestPendingDebugExceptions, 0x1001, true));
    ContinueFixture no_movss;
    no_movss.Write(1);
    no_movss.input.exception_bitmap = 1U << 13;
    no_movss.capture.guest.Put(kVmcsFieldGuestInterruptibilityInfo, 8);
    no_movss.capture.guest.Put(kVmcsFieldGuestPendingDebugExceptions, 0x1001);
    Check(state, "native GP exit without MOVSS follows the fault-like pending-debug save rule",
        no_movss.Build() == NativeContinueStatus::Success && no_movss.Has(kVmcsFieldGuestPendingDebugExceptions, 0, true));
    ContinueFixture real;
    real.Write(1);
    real.capture.guest.Put(kVmcsFieldGuestCr0, 0);
    real.capture.guest.Put(kVmcsFieldGuestEfer, 0);
    Check(state, "native real-mode GP injection does not request a protected-mode error-code frame",
        real.Build() == NativeContinueStatus::Success && real.Has(kVmcsFieldVmentryIntrInfo, 0x8000030D));
    ContinueFixture df_step;
    df_step.capture.raw_reason = 0;
    df_step.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000B08);
    df_step.capture.guest.Put(kVmcsFieldGuestRflags, 0x302);
    Check(state, "native injected DF normalizes blocked TF pending state without adding RF",
        df_step.Build() == NativeContinueStatus::Success && df_step.Has(kVmcsFieldGuestPendingDebugExceptions, 0x4000) &&
        df_step.Has(kVmcsFieldGuestRflags, 0x302, true));
    ContinueFixture intercepted;
    intercepted.Write(1);
    intercepted.input.exception_bitmap = 1U << 13;
    intercepted.capture.guest.Put(kVmcsFieldGuestRflags, 0x202);
    const bool built = intercepted.Build() == NativeContinueStatus::Success;
    const bool synthesized = built && BuildNativeContinueGpExit(intercepted.plan, intercepted.capture);
    u64 info = 0, flags = 0;
    Check(state, "native emulated GP requested by L1 becomes a normal fault exit instead of bypassing its bitmap",
        synthesized && intercepted.plan.action == NativeContinueAction::ReflectGp &&
        intercepted.capture.raw_reason == 0 && !intercepted.capture.entry_failure &&
        intercepted.capture.metadata.Get(kVmcsFieldVmExitIntrInfo, info) && info == 0x80000B0D &&
        intercepted.capture.guest.Get(kVmcsFieldGuestRflags, flags) && flags == (kRf | 0x202));
    for (const bool undefined_nmi : {false, true}) {
        ContinueFixture df;
        df.capture.raw_reason = 0;
        df.capture.metadata.Put(kVmcsFieldExitReason, 0);
        df.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, undefined_nmi ? 0x80001B08U : 0x80000B08U);
        df.capture.guest.Put(kVmcsFieldGuestPendingDebugExceptions, 0x1000);
        Check(state, "native L0-only DF reinjection ignores undefined IRET metadata and preserves saved NMI blocking",
            df.Build() == NativeContinueStatus::Success && df.Has(kVmcsFieldVmentryIntrInfo, 0x80000B08) &&
            df.Has(kVmcsFieldGuestInterruptibilityInfo, 0xA) && df.Has(kVmcsFieldGuestPendingDebugExceptions, 0));
    }
    ContinueFixture vectoring;
    vectoring.capture.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0x8000030E);
    Check(state, "native impossible instruction exit with active event vectoring does not overwrite the first event",
        vectoring.Build() == NativeContinueStatus::UnsupportedState && vectoring.plan.writes.count == 0);
}

void CheckControl(TestState& state) {
    NativeVmEntryControl control{};
    const bool staged = InitializeNativeVmEntryControl(control, 0x10000, 0x1000) &&
        ArmNativeVmEntryControl(control, 0x2000, 0x2000, 1, false);
    bool physical = false;
    Check(state, "native continuation cannot publish VMRESUME before any physical execution was observed",
        staged && !ResumeNativeVmEntryControl(control, 0x2000, 1, physical));
    const bool first = ObserveNativeVmEntryExit(physical, 31);
    Check(state, "native repeated internal exits keep one entry sequence and publish physical VMRESUME02",
        first && physical && ResumeNativeVmEntryControl(control, 0x2000, 1, physical) &&
        ObserveNativeVmEntryExit(physical, 32) && ResumeNativeVmEntryControl(control, 0x2000, 1, physical) &&
        control.sequence == 1 && control.action == NativeVmEntryAction::Resume02 &&
        control.phase == NativeVmEntryPhase::Pending02);
    Check(state, "native entry failure after L2 ran cannot be reflected as its original L1 launch failure",
        !ObserveNativeVmEntryExit(physical, 0x80000021) && physical);
    bool initial = false;
    Check(state, "native first physical entry failure keeps its initial virtual failure path",
        ObserveNativeVmEntryExit(initial, 0x80000021) && !initial);
    Check(state, "native stale sequence or another current VMCS cannot publish continuation",
        !ResumeNativeVmEntryControl(control, 0x2000, 2, physical) &&
        !ResumeNativeVmEntryControl(control, 0x1000, 1, physical));
}

void CheckVmxMsrs(TestState& state) {
    const auto bank = BuildTestNativeVmxMsrBank();
    const auto bind = [&bank](ContinueFixture& fixture, u32 msr) {
        fixture.input.vmx_msrs = &bank;
        fixture.input.msr_generation = bank.capabilities.generation;
        fixture.input.msr_cpu = bank.capabilities.logical_index;
        fixture.input.registers.rcx = 0x100000000ULL | msr;
    };
    ContinueFixture read;
    bind(read, 0x480);
    read.capture.guest.Put(kVmcsFieldGuestRflags, kRf | 0xAD7);
    Check(state, "native L0-only VMX capability reads use the shared bank and preserve arithmetic flags",
        bank.data_ready && read.Build() == NativeContinueStatus::Success &&
        read.plan.registers.rax == static_cast<u32>(bank.capabilities.vmx_basic) &&
        read.plan.registers.rdx == static_cast<u32>(bank.capabilities.vmx_basic >> 32) &&
        read.plan.registers.xss == 0x100 && read.Has(kVmcsFieldGuestRip, 0x1002) &&
        read.Has(kVmcsFieldGuestRflags, 0xAD7));
    ContinueFixture write;
    bind(write, 0x3A);
    write.Write(bank.capabilities.feature_control);
    const auto original = write.input.registers;
    Check(state, "native L0-only FEATURE_CONTROL writes inject GP without retiring or publishing result registers",
        write.Build() == NativeContinueStatus::Success && write.Has(kVmcsFieldGuestRip, 0x1000) &&
        write.Has(kVmcsFieldVmentryIntrInfo, 0x80000B0D) && write.plan.registers.rax == original.rax &&
        write.plan.registers.rdx == original.rdx);
    ContinueFixture reflect;
    bind(reflect, 0x480);
    reflect.Write(0);
    reflect.input.exception_bitmap = 1U << 13;
    Check(state, "native VMX capability write GP obeys the L1 exception interception policy",
        reflect.Build() == NativeContinueStatus::Success && reflect.plan.action == NativeContinueAction::ReflectGp &&
        BuildNativeContinueGpExit(reflect.plan, reflect.capture) && reflect.capture.raw_reason == 0);
    ContinueFixture stale;
    bind(stale, 0x480);
    ++stale.input.msr_generation;
    Check(state, "native a stale VMX capability bank cannot authorize L2 reentry or fabricate a GP",
        stale.Build() == NativeContinueStatus::BackendFailure && stale.plan.writes.count == 0);
    ContinueFixture user;
    bind(user, 0x480);
    user.capture.guest.Put(kVmcsFieldGuestSsArBytes, 0xC0F3);
    Check(state, "native CPL three VMX capability reads generate architectural GP rather than using root privilege",
        user.Build() == NativeContinueStatus::Success && user.Has(kVmcsFieldVmentryIntrInfo, 0x80000B0D));
    const auto absent = BuildTestNativeVmxMsrBank(false, false);
    ContinueFixture unavailable;
    bind(unavailable, 0x48D);
    unavailable.input.vmx_msrs = &absent;
    Check(state, "native absent optional capability reads fault while the original entry ticket remains pending",
        absent.data_ready && unavailable.Build() == NativeContinueStatus::Success &&
        unavailable.Has(kVmcsFieldVmentryIntrInfo, 0x80000B0D));
}

}  // namespace

void RunNativeL2ContinueContract(TestState& state) {
    CheckMsrs(state);
    CheckDebugAndModes(state);
    CheckExceptions(state);
    CheckControl(state);
    CheckVmxMsrs(state);
}

}  // namespace knhv_tests
