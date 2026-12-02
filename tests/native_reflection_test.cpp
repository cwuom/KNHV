#include "test_support.h"
#include "knhv_native_reflection.h"
#include "knhv_vmx_arch.h"

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr u64 kKernel = 0xFFFF800000000000ULL;
constexpr u64 kPat = 0x0007040600070406ULL;
constexpr u32 kHostLoads = (1U << 9) | (1U << 19) | (1U << 21) | (1U << 28);
constexpr u32 kPhysicalLoads = (1U << 2) | (1U << 9) | (1U << 14) | (1U << 15) | (1U << 20);

struct ReflectionFixture {
    NativeHost12Result host{};
    NativeVmexitCapture capture{};
    NativeVmcsImage source{};
    NativeVmcs02Plan runtime{};
    VmxCapabilitySample cpu{};
    NativeReflectionPlan plan{};
    NativeReflectionInput input{&host, &capture, &source, &runtime, &cpu,
        {0xE001003B, 0x12345000, 0x2060, true}, 48};

    ReflectionFixture() {
        host.status = NativeHost12Status::Valid;
        host.exit_controls = kHostLoads;
        runtime.virtual_exit = kHostLoads;
        runtime.virtual_entry = 1U << 9;
        cpu.cr0_fixed0 = 0x80000021;
        cpu.cr0_fixed1 = 0xFFFFFFFF;
        cpu.cr4_fixed0 = kCr4Vmxe;
        cpu.cr4_fixed1 = 0x0FFFFFFF;
        cpu.entry_controls.allowed_one = 0xFFFFFFFF;
        for (const auto field : {kVmcsFieldHostEsSelector, kVmcsFieldHostSsSelector,
             kVmcsFieldHostDsSelector, kVmcsFieldHostFsSelector, kVmcsFieldHostGsSelector}) host.state.Put(field, 0);
        host.state.Put(kVmcsFieldHostCsSelector, 0x10);
        host.state.Put(kVmcsFieldHostTrSelector, 0x40);
        host.state.Put(kVmcsFieldHostCr0, 0x80050025);
        host.state.Put(kVmcsFieldHostCr3, 0xABC01234);
        host.state.Put(kVmcsFieldHostCr4, 0x2020);
        host.state.Put(kVmcsFieldHostRsp, kKernel + 0x20000);
        host.state.Put(kVmcsFieldHostRip, kKernel + 0x10000);
        for (const auto field : {kVmcsFieldHostFsBase, kVmcsFieldHostGsBase, kVmcsFieldHostTrBase,
             kVmcsFieldHostGdtrBase, kVmcsFieldHostIdtrBase, kVmcsFieldHostSysenterEsp,
             kVmcsFieldHostSysenterEip, kVmcsFieldHostSsp, kVmcsFieldHostInterruptSspTable})
            host.state.Put(field, kKernel + 0x1000ULL * (field & 0xFFU));
        host.state.Put(kVmcsFieldHostSysenterCs, 0xABCD0010);
        host.state.Put(kVmcsFieldHostPat, kPat);
        host.state.Put(kVmcsFieldHostEfer, 0xD01);
        host.state.Put(kVmcsFieldHostSCet, 0x1008);
        host.state.Put(kVmcsFieldHostPerfGlobalCtrl, 0x700000001ULL);
        source.Put(kVmcsFieldEntryControls, kPhysicalLoads);
        source.Put(kVmcsFieldExitControls, kHostLoads | (1U << 2) | (1U << 18) | (1U << 20));
        for (const auto field : {kVmcsFieldCr0GuestHostMask, kVmcsFieldCr0ReadShadow,
             kVmcsFieldCr4ReadShadow}) source.Put(field, 0);
        source.Put(kVmcsFieldCr4GuestHostMask, kCr4Vmxe);
        source.Put(kVmcsFieldGuestInterruptibilityInfo, 8);
        for (const auto field : {kVmcsFieldGuestPat, kVmcsFieldGuestEfer, kVmcsFieldGuestSCet,
             kVmcsFieldGuestSsp, kVmcsFieldGuestInterruptSspTable}) {
            const u64 value = field == kVmcsFieldGuestPat ? kPat : field == kVmcsFieldGuestEfer ? 0xD01 : 0;
            source.Put(field, value);
            runtime.image.Put(field, value);
        }
        capture.status = NativeVmexitStatus::Success;
        capture.raw_reason = 10;
        capture.metadata.Put(kVmcsFieldExitReason, 10);
        capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0);
        capture.guest.Put(kVmcsFieldGuestInterruptibilityInfo, 0x1B);
        capture.guest.Put(kVmcsFieldGuestPat, 0x0606060606060606ULL);
        capture.guest.Put(kVmcsFieldGuestEfer, 0x801);
        capture.guest.Put(kVmcsFieldGuestSCet, 0x2008);
        capture.guest.Put(kVmcsFieldGuestSsp, kKernel + 0x40000);
        capture.guest.Put(kVmcsFieldGuestInterruptSspTable, kKernel + 0x50000);
    }
    NativeReflectionStatus Build() { return BuildNativeReflectionPlan(input, plan); }
    bool Has(u32 field, u64 expected) const { u64 value = 0; return plan.image.Get(field, value) && value == expected; }
    u64 Host(u32 field) const { u64 value = 0; host.state.Get(field, value); return value; }
    void ExitControls(u32 value) { host.exit_controls = value; runtime.virtual_exit = value; }
    void Failed(u32 reason = 33) {
        capture.entry_failure = true;
        capture.raw_reason = 0x80000000U | reason;
        capture.metadata.Put(kVmcsFieldExitReason, capture.raw_reason);
        capture.guest.count = 0;
    }
};

void CheckHostLoad(TestState& state) {
    ReflectionFixture fixture;
    Check(state, "native reflection maps HOST12 registers with the architectural CR inheritance rules",
        fixture.Build() == NativeReflectionStatus::Success && fixture.plan.image.count == 59 &&
        fixture.Has(kVmcsFieldGuestCr0, 0xE0050035) && fixture.Has(kVmcsFieldGuestCr3, 0xABC01234) &&
        fixture.Has(kVmcsFieldGuestCr4, 0x2020) && fixture.Has(kVmcsFieldCr4ReadShadow, kCr4Vmxe) &&
        fixture.Has(kVmcsFieldGuestRip, kKernel + 0x10000) && fixture.Has(kVmcsFieldGuestRsp, kKernel + 0x20000) &&
        fixture.Has(kVmcsFieldGuestRflags, 2) && fixture.Has(kVmcsFieldGuestDr7, 0x400) &&
        fixture.Has(kVmcsFieldGuestDebugctl, 0) && fixture.Has(kVmcsFieldGuestSysenterCs, 0xABCD0010));
    Check(state, "native reflection creates hardware host hidden segments without consulting GDT memory",
        fixture.plan.Succeeded() && fixture.Has(kVmcsFieldGuestCsArBytes, 0xA09B) &&
        fixture.Has(kVmcsFieldGuestCsBase, 0) && fixture.Has(kVmcsFieldGuestCsLimit, 0xFFFFFFFF) &&
        fixture.Has(kVmcsFieldGuestFsSelector, 0) && fixture.Has(kVmcsFieldGuestFsArBytes, 0x10000) &&
        fixture.Has(kVmcsFieldGuestFsBase, fixture.Host(kVmcsFieldHostFsBase)) &&
        fixture.Has(kVmcsFieldGuestSsArBytes, 0x14000) && fixture.Has(kVmcsFieldGuestLdtrArBytes, 0x10000) &&
        fixture.Has(kVmcsFieldGuestTrArBytes, 0x8B) && fixture.Has(kVmcsFieldGuestTrLimit, 0x67) &&
        fixture.Has(kVmcsFieldGuestGdtrLimit, 0xFFFF) && fixture.Has(kVmcsFieldGuestIdtrLimit, 0xFFFF));
    ReflectionFixture data;
    for (const auto field : {kVmcsFieldHostEsSelector, kVmcsFieldHostSsSelector,
         kVmcsFieldHostDsSelector, kVmcsFieldHostFsSelector, kVmcsFieldHostGsSelector}) data.host.state.Put(field, 0x18);
    Check(state, "native usable data segments receive the fixed host limit and access rights",
        data.Build() == NativeReflectionStatus::Success && data.Has(kVmcsFieldGuestSsArBytes, 0xC093) &&
        data.Has(kVmcsFieldGuestSsLimit, 0xFFFFFFFF) && data.Has(kVmcsFieldGuestGsArBytes, 0xC093) &&
        data.Has(kVmcsFieldGuestDsBase, 0));
    Check(state, "native reflection resets activity and pending debug while preserving NMI blocking",
        fixture.plan.Succeeded() && fixture.Has(kVmcsFieldGuestActivityState, 0) &&
        fixture.Has(kVmcsFieldGuestPendingDebugExceptions, 0) && fixture.Has(kVmcsFieldGuestInterruptibilityInfo, 8) &&
        fixture.Has(kVmcsFieldVmentryIntrInfo, 0));
    ReflectionFixture wide;
    wide.host.state.Put(kVmcsFieldHostRip, 0x0010800000001000ULL);
    wide.host.state.Put(kVmcsFieldHostRsp, 0x1234000000000001ULL);
    Check(state, "native reflection does not invent paging-mode canonical checks for validated HOST addresses",
        wide.Build() == NativeReflectionStatus::Success && wide.Has(kVmcsFieldGuestRip, 0x0010800000001000ULL) &&
        wide.Has(kVmcsFieldGuestRsp, 0x1234000000000001ULL));
}

void CheckInheritance(TestState& state) {
    ReflectionFixture inherited;
    inherited.ExitControls(1U << 9);
    Check(state, "native LOAD-disabled host MSRs inherit the live L2 values rather than the saved L1",
        inherited.Build() == NativeReflectionStatus::Success && inherited.Has(kVmcsFieldGuestPat, 0x0606060606060606ULL) &&
        inherited.Has(kVmcsFieldGuestEfer, 0xD01) && inherited.Has(kVmcsFieldGuestSCet, 0x2008) &&
        inherited.Has(kVmcsFieldGuestSsp, kKernel + 0x40000) &&
        inherited.Has(kVmcsFieldGuestInterruptSspTable, kKernel + 0x50000));
    ReflectionFixture loaded;
    Check(state, "native LOAD-enabled host MSRs come from validated HOST12",
        loaded.Build() == NativeReflectionStatus::Success && loaded.Has(kVmcsFieldGuestPat, kPat) &&
        loaded.Has(kVmcsFieldGuestSCet, 0x1008) && loaded.Has(kVmcsFieldGuestSsp, loaded.Host(kVmcsFieldHostSsp)));
    ReflectionFixture nmi;
    nmi.capture.raw_reason = 0;
    nmi.capture.metadata.Put(kVmcsFieldExitReason, 0);
    nmi.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000202);
    nmi.capture.guest.Put(kVmcsFieldGuestInterruptibilityInfo, 0);
    Check(state, "native direct NMI exit blocks NMI in the reflected host even if saved guest was unblocked",
        nmi.Build() == NativeReflectionStatus::Success && nmi.Has(kVmcsFieldGuestInterruptibilityInfo, 8));
    ReflectionFixture no_cet;
    no_cet.cpu.entry_controls.allowed_one &= ~(1U << 20);
    no_cet.ExitControls((1U << 9) | (1U << 19) | (1U << 21));
    u64 ignored = 0;
    Check(state, "native reflection skips unsupported CET fields and keeps physical entry controls valid",
        no_cet.Build() == NativeReflectionStatus::Success && !no_cet.plan.image.Get(kVmcsFieldGuestSCet, ignored));
    ReflectionFixture shared_cet;
    shared_cet.source.Put(kVmcsFieldEntryControls, kPhysicalLoads & ~(1U << 20));
    shared_cet.ExitControls((1U << 9) | (1U << 19) | (1U << 21));
    Check(state, "native reflection leaves CET state alone when a capable root does not load it",
        shared_cet.Build() == NativeReflectionStatus::Success &&
        shared_cet.Has(kVmcsFieldEntryControls, kPhysicalLoads & ~(1U << 20)) &&
        !shared_cet.plan.image.Get(kVmcsFieldGuestSCet, ignored) &&
        !shared_cet.plan.image.Get(kVmcsFieldGuestSsp, ignored) &&
        !shared_cet.plan.image.Get(kVmcsFieldGuestInterruptSspTable, ignored));
    ReflectionFixture unloadable_cet;
    unloadable_cet.source.Put(kVmcsFieldEntryControls, kPhysicalLoads & ~(1U << 20));
    Check(state, "native reflection refuses a HOST12 CET load that the root cannot perform",
        unloadable_cet.Build() == NativeReflectionStatus::InvalidControls &&
        unloadable_cet.plan.failure_field == kVmcsFieldHostSCet && unloadable_cet.plan.image.count == 0);
    ReflectionFixture perf;
    perf.ExitControls(kHostLoads | (1U << 12));
    Check(state, "native host PERF load programs the physical guest MSR and enables its entry load",
        perf.Build() == NativeReflectionStatus::Success && perf.Has(kVmcsFieldGuestPerfGlobalCtrl, 0x700000001ULL) &&
        perf.Has(kVmcsFieldEntryControls, kPhysicalLoads | (1U << 13)));
    ReflectionFixture perf_inherit;
    perf_inherit.source.Put(kVmcsFieldEntryControls, kPhysicalLoads | (1U << 13));
    Check(state, "native disabled host PERF load removes a stale guest entry load to preserve hardware inheritance",
        perf_inherit.Build() == NativeReflectionStatus::Success && perf_inherit.Has(kVmcsFieldEntryControls, kPhysicalLoads));
    ReflectionFixture root_perf;
    u64 exit = 0;
    root_perf.source.Get(kVmcsFieldExitControls, exit);
    root_perf.source.Put(kVmcsFieldExitControls, exit | (1U << 12));
    root_perf.ExitControls(kHostLoads | (1U << 12));
    Check(state, "native root PERF loading needs a virtual bank before enabling future native01 inheritance",
        root_perf.Build() == NativeReflectionStatus::UnsupportedState && root_perf.plan.image.count == 0);
}

void CheckFailure(TestState& state) {
    ReflectionFixture high_cr3;
    high_cr3.input.observed.cr3 |= 1ULL << 61;
    Check(state, "native preserved CR3 high bits cannot be silently discarded or published into an invalid01 guest",
        high_cr3.Build() == NativeReflectionStatus::UnsupportedState && high_cr3.plan.image.count == 0 &&
        high_cr3.plan.failure_field == kVmcsFieldGuestCr3);
    for (const u32 reason : {33U, 41U}) {
        ReflectionFixture failed;
        failed.Failed(reason);
        Check(state, "native failed entry reflects determinate HOST loads without consuming unsaved guest fields",
            failed.Build() == NativeReflectionStatus::Success && failed.Has(kVmcsFieldGuestPat, kPat) &&
            failed.Has(kVmcsFieldGuestInterruptibilityInfo, 8));
    }
    ReflectionFixture no_proof;
    no_proof.Failed(34);
    Check(state, "native MSR-load failure cannot produce runnable reflection without proven source and prefix",
        no_proof.Build() == NativeReflectionStatus::InvalidInput && no_proof.plan.image.count == 0);
    ReflectionFixture machine_check;
    machine_check.Failed(41);
    machine_check.ExitControls(1U << 9);
    machine_check.runtime.msr_lists.ranges[0].count = 1;
    Check(state, "machine-check entry failure cannot infer an unknown nonzero MSR prefix from equal initial images",
        machine_check.Build() == NativeReflectionStatus::UnsupportedState && machine_check.plan.image.count == 0);
    machine_check.ExitControls(kHostLoads);
    Check(state, "explicit HOST12 loads remain determinate after a machine-check entry failure with an unknown prefix",
        machine_check.Build() == NativeReflectionStatus::Success && machine_check.Has(kVmcsFieldGuestPat, kPat));
    ReflectionFixture same;
    same.Failed();
    same.ExitControls(1U << 9);
    Check(state, "native failed entry can inherit MSRs proven unchanged across all loading phases",
        same.Build() == NativeReflectionStatus::Success && same.Has(kVmcsFieldGuestPat, kPat) &&
        same.Has(kVmcsFieldGuestEfer, 0xD01));
    for (const auto field : {kVmcsFieldGuestPat, kVmcsFieldGuestEfer, kVmcsFieldGuestSCet}) {
        ReflectionFixture unknown;
        unknown.Failed();
        unknown.ExitControls(1U << 9);
        unknown.runtime.image.Put(field, 0x800);
        Check(state, "native failed-entry partial MSR loading cannot be replaced with guessed L1 state",
            unknown.Build() == NativeReflectionStatus::UnsupportedState && unknown.plan.image.count == 0 &&
            unknown.plan.failure_field == field);
    }
    ReflectionFixture missing;
    missing.host.state.count = 0;
    Check(state, "native missing HOST input cannot publish a partial runnable reflection image",
        missing.Build() == NativeReflectionStatus::ReadFailed && missing.plan.image.count == 0);
    ReflectionFixture invalid;
    invalid.input.observed.valid = false;
    Check(state, "native reflection requires a valid observation of bits unchanged by physical host loading",
        invalid.Build() == NativeReflectionStatus::InvalidInput && invalid.plan.image.count == 0);
}

void CheckNmiBlocking(TestState& state) {
    for (u32 mode = 0; mode < 2; ++mode) {
        for (u32 blocked = 0; blocked < 2; ++blocked) {
            for (u32 direct = 0; direct < 2; ++direct) {
                ReflectionFixture f;
                f.runtime.virtual_pin = (1U << 3) | (mode != 0 ? 1U << 5 : 0);
                f.capture.guest.Put(kVmcsFieldGuestInterruptibilityInfo, blocked * 8);
                if (direct != 0) {
                    f.capture.raw_reason = 0;
                    f.capture.metadata.Put(kVmcsFieldExitReason, 0);
                    f.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000202);
                }
                const u64 host_blocking = direct != 0 || (mode == 0 && blocked != 0) ? 8 : 0;
                u64 saved = ~u64{0};
                Check(state, "HOST12 blocking separates virtual NMI state from physical NMI blocking",
                    f.Build() == NativeReflectionStatus::Success &&
                    f.Has(kVmcsFieldGuestInterruptibilityInfo, host_blocking) &&
                    f.capture.guest.Get(kVmcsFieldGuestInterruptibilityInfo, saved) && saved == blocked * 8);
            }
        }
        for (u32 blocked = 0; blocked < 2; ++blocked) {
            ReflectionFixture f;
            f.runtime.virtual_pin = (1U << 3) | (mode != 0 ? 1U << 5 : 0);
            f.source.Put(kVmcsFieldGuestInterruptibilityInfo, blocked * 8);
            f.Failed(33);
            Check(state, "failed entry retains pre-entry L1 NMI blocking in either virtual NMI mode",
                f.Build() == NativeReflectionStatus::Success &&
                f.Has(kVmcsFieldGuestInterruptibilityInfo, blocked * 8));
        }
    }
    ReflectionFixture f;
    f.capture.raw_reason = 0;
    f.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000202);
    Check(state, "an unrequested NMI exit is not attributed to L1",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::BackendFailure);
    f.runtime.virtual_pin = 1U << 3;
    Check(state, "a requested direct NMI exit belongs to L1",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::L1);
    f.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000203);
    Check(state, "an invalid NMI vector cannot authorize L1 reflection",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::BackendFailure);
    f.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000A02);
    Check(state, "an NMI carrying an invalid error-code flag cannot authorize L1 reflection",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::BackendFailure);
    f.capture.raw_reason = 8;
    Check(state, "an unrequested NMI window is not attributed to L1",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::BackendFailure);
    f.runtime.virtual_primary = 1U << 22;
    Check(state, "NMI window ownership requires virtual NMI enablement",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::BackendFailure);
    f.runtime.virtual_pin |= 1U << 5;
    Check(state, "an L1 requested virtual NMI window belongs to L1",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::L1);
    f.runtime.virtual_pin = 1U << 5;
    Check(state, "an inconsistent virtual NMI window owner is rejected",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::BackendFailure);
    f.capture.raw_reason = 52;
    f.runtime.virtual_pin = 1U << 3;
    Check(state, "an unrequested physical timer cannot be reflected as an L1 exit",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::BackendFailure);
    f.runtime.virtual_pin |= 1U << 6;
    Check(state, "an actual L1 timer request retains its own exit classification",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::L1);
}

void CheckOwnership(TestState& state) {
    ReflectionFixture fixture;
    u8 bitmap[kNestedPageSize]{};
    const auto classify = [&](u64 rcx = 0, u64 exceptions = 0) {
        return ClassifyNativeReflectionExit(fixture.capture, fixture.runtime, bitmap, exceptions, rcx);
    };
    Check(state, "native unconditional instruction exit belongs to L1", classify() == NativeReflectionOwner::L1);
    fixture.capture.raw_reason = 31;
    fixture.runtime.virtual_primary = 1U << 28;
    Check(state, "native L0-only XSS read must not become a fabricated L1 MSR exit",
        classify(0xDA0) == NativeReflectionOwner::L0);
    bitmap[0xDA0 / 8] = 1U << (0xDA0 & 7U);
    Check(state, "native L1-requested XSS read belongs to L1", classify(0xDA0) == NativeReflectionOwner::L1);
    fixture.capture.raw_reason = 32;
    Check(state, "native L1 read intercept cannot authorize reflection of an L0-only MSR write",
        classify(0xDA0) == NativeReflectionOwner::L0);
    fixture.runtime.virtual_primary = 0;
    Check(state, "native disabled virtual MSR bitmap intercepts every MSR for L1",
        classify(0xDA0) == NativeReflectionOwner::L1);
    fixture.capture.raw_reason = 0;
    fixture.capture.metadata.Put(kVmcsFieldExitReason, 0);
    fixture.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000B08);
    fixture.capture.metadata.Put(kVmcsFieldVmExitIntrErrorCode, 0);
    Check(state, "native L0 double-fault guard reflects only when L1 also requested it",
        classify() == NativeReflectionOwner::L0 && classify(0, 1U << 8) == NativeReflectionOwner::L1);
    fixture.Failed(34);
    Check(state, "native physical MSR-load failure with zero physical lists is a backend failure",
        classify() == NativeReflectionOwner::BackendFailure);
}

void CheckExceptionOwnership(TestState& state) {
    ReflectionFixture f;
    f.capture.raw_reason = 0;
    f.capture.metadata.Put(kVmcsFieldExitReason, 0);
    f.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000B0D);
    f.capture.metadata.Put(kVmcsFieldVmExitIntrErrorCode, 0);
    Check(state, "an unrequested ordinary exception cannot authorize L1 reflection",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::BackendFailure);
    Check(state, "an explicitly intercepted GP remains an L1 exit",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 1U << 13, 0) == NativeReflectionOwner::L1);
    f.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000B0E);
    Check(state, "default PF comparison with bitmap clear cannot authorize an unrequested fault",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 0, 0) == NativeReflectionOwner::BackendFailure);
    Check(state, "default PF comparison with bitmap set retains the requested fault",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, 1U << 14, 0) == NativeReflectionOwner::L1);
    for (const u32 bitmap : {0U, 1U}) {
        for (const u32 error : {0U, 1U}) {
            const NativeExceptionPolicy policy{bitmap << 14, 1, 0};
            f.capture.metadata.Put(kVmcsFieldVmExitIntrErrorCode, error);
            const bool intercepted = (bitmap != 0) == (error == 0);
            Check(state, "PF ownership applies the frozen bitmap mask and match in all four combinations",
                (ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, policy, 0) == NativeReflectionOwner::L1) == intercepted);
        }
    }
    f.capture.metadata.Put(kVmcsFieldVmExitIntrErrorCode, 0);
    Check(state, "PF match bits outside the mask remain a legal comparison that never matches",
        ClassifyNativeReflectionExit(f.capture, f.runtime, nullptr, NativeExceptionPolicy{0, 1, 2}, 0) == NativeReflectionOwner::L1);
    for (const u32 info : {0x80000501U, 0x80000603U, 0x80000604U}) {
        f.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, info);
        const NativeExceptionPolicy policy{1U << (info & 0xFFU), 0, 0};
        Check(state, "an intercepted software exception can be reflected with no error code",
            ClassifyNativeExceptionExit(f.capture, policy) == NativeExceptionOwner::L1);
        f.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, info | (1U << 11));
        Check(state, "a software exception cannot carry the hardware error-code flag",
            ClassifyNativeExceptionExit(f.capture, policy) == NativeExceptionOwner::Invalid);
    }
}

}  // namespace

void RunNativeReflectionContract(TestState& state) {
    for (const bool acknowledge : {false, true}) {
        ReflectionFixture external;
        external.capture.raw_reason = 1;
        external.capture.metadata.Put(kVmcsFieldExitReason, 1);
        external.capture.metadata.Put(kVmcsFieldVmExitIntrInfo, acknowledge ? 0x80000051U : 0U);
        external.runtime.virtual_pin |= 1U;
        external.ExitControls(kHostLoads | (acknowledge ? 1U << 15 : 0));
        Check(state, "external IRQ exits transfer to the unmodified L1 host independently of ACK policy",
            ClassifyNativeReflectionExit(external.capture, external.runtime, nullptr, 0, 0) == NativeReflectionOwner::L1 &&
            external.Build() == NativeReflectionStatus::Success &&
            external.Has(kVmcsFieldGuestRip, external.Host(kVmcsFieldHostRip)));
    }
    ReflectionFixture stop;
    stop.capture.raw_reason = 18;
    stop.capture.metadata.Put(kVmcsFieldExitReason, 18);
    stop.capture.metadata.Put(kVmcsFieldVmExitInstructionLength, 3);
    Check(state, "an ordinary L2 VMCALL stays owned by L1 even when RCX equals the private stop magic",
        ClassifyNativeReflectionExit(stop.capture, stop.runtime, nullptr, 0, 0x13371337) == NativeReflectionOwner::L1);
    CheckHostLoad(state);
    CheckInheritance(state);
    CheckFailure(state);
    CheckNmiBlocking(state);
    CheckOwnership(state);
    CheckExceptionOwnership(state);
}

}  // namespace knhv_tests
