#include "test_support.h"
#include "native_nmi_injection_fixture.h"
#include "knhv_native_teardown.h"
#include "knhv_native_restore.h"
#include <array>

extern "C" knhv::u64 HvTestTeardownDecision(knhv::u64 decision);
extern "C" void HvTestTeardownStack(knhv::u64* output);
extern "C" bool HvTestRootNmiLatch(knhv::NativeRootNmiControl*, knhv::u64* output);

namespace knhv_tests {
namespace {
using namespace knhv;
using Decision = NativeTeardownDecision;
using NmiState = NativeTeardownReadiness;
struct Fixture {
    const std::unique_ptr<nmi_injection_tests::InjectionFixture> storage = std::make_unique<nmi_injection_tests::InjectionFixture>();
    nmi_injection_tests::InjectionFixture& f = *storage;
    NativeDeferredUnloadInput source{};
    NativeVmxCompletionPlan deferred{};
    NativeNmiBinding root{};
    std::array<u64, 15> gprs{};
    std::array<u64, 64> xstate{};
    u64 request = 1, abort = 1, ctx_rip = 0x1003, ctx_rsp = 0x4000, ctx_flags = 0x10202;
    u32 consumed = 0, restored = 0, resumes = 0, readiness_reads = 0, arrival_read = 0;
    bool ready = false, authorized = true, execution = true, native_restore = true, mappings = true;
    bool before_consume = false, after_consume = false, fail_restore = false, during_mapping = false;
    NativeHandoffMappingStatus mapping_status = NativeHandoffMappingStatus::Success;
    Fixture() {
        ready = f.ready && CompleteNestedEntry(f.owner, f.ticket, NestedEntryCompletion::Cancelled);
        f.current = f.binding.vmcs01;
        ready = ready && RestoreNativeVmEntryControl(f.entry, f.current, f.binding.sequence);
        f.pending = 0;
        f.fields[kVmcsFieldGuestRip] = ctx_rip; f.fields[kVmcsFieldGuestRflags] = ctx_flags;
        f.fields[kVmcsFieldGuestCsArBytes] = 0xA09B; f.fields[kVmcsFieldPinControls] = 0x3E;
        source.identity = {f.binding.owner, f.binding.vmcs01, f.binding.frame, f.binding.sequence, f.binding.cpu, 18, 1};
        source.original.rip = 0x1000; source.original.rsp = ctx_rsp; source.original.rflags = ctx_flags;
        source.original.instruction_length = 3; source.original.update_vmx_status = false;
        source.retired_rip = ctx_rip;
        root = {f.binding.owner, f.binding.idt, f.binding.vmcs01, f.binding.frame, f.binding.cpu, f.binding.sequence};
        for (u32 index = 0; index < gprs.size(); ++index) gprs[index] = 0xABC000000000ULL + index;
        xstate.fill(0xFEDCBA9876543210ULL);
        f.ResetIo();
    }
    void Latch() {
        std::array<u64, 4> output{};
        ready = ready && HvTestRootNmiLatch(&f.capture, output.data());
    }
    bool Identity(bool taken, bool resumed) {
        return f.Touch() && ready && authorized && request == (taken ? 0U : 1U) && abort == (resumed ? 0U : 1U) &&
            native_restore != resumed && ctx_rip == source.retired_rip && ctx_rsp == source.original.rsp &&
            ctx_flags == (resumed ? deferred.rflags : source.original.rflags) && f.current == source.identity.vmcs01 &&
            f.entry.sequence == source.identity.sequence && source.identity.cpu == f.binding.cpu &&
            IsNativeVmEntryControlValid(f.entry, source.identity.owner, source.identity.vmcs01);
    }
    bool ExecutionReady() { return f.Touch() && execution && IsNestedEntryQuiescent(f.owner); }
    NativeHandoffMappingDisposition MappingsReady() {
        if (during_mapping) Latch();
        return mappings ? ClassifyNativeHandoffMapping(mapping_status) : NativeHandoffMappingDisposition::Unavailable;
    }
    NmiState Events() const {
        return InspectNativeTeardownNmi(f.capture, f.delivery, f.kick, f.injection, root, f.binding);
    }
    NmiState Readiness() {
        if (++readiness_reads == arrival_read) Latch();
        return f.Touch() ? Events() : NmiState::Invalid;
    }
    bool Consume() {
        if (before_consume) Latch();
        if (!f.Touch() || request != 1 || Events() != NmiState::Ready) return false;
        request = 0; ++consumed;
        if (after_consume) Latch();
        return true;
    }
    bool RestoreRequest() {
        if (!f.Touch() || fail_restore || request != 0) return false;
        request = 1; ++restored; return true;
    }
    bool ReadCurrent(u64& value) { return f.ReadCurrent(value); }
    bool ReadField(u32 field, u64& value) { return f.Read(field, value); }
    bool WriteField(u32 field, u64 value) { return f.Write(field, value); }
    bool CommitContext(const NativeVmxCompletionPlan& plan) {
        if (!Identity(false, false)) return false;
        ctx_rip = plan.rip; ctx_rsp = plan.rsp; ctx_flags = plan.rflags; return true;
    }
    bool Defer() {
        if (!CommitNativeDeferredUnload(*this, source, deferred)) return false;
        abort = 0; native_restore = false; ++resumes; return true;
    }
    Decision Mark() { return CommitNativeTeardownMarker(*this); }
};

struct DeliveryOps {
    Fixture& owner;
    bool Identity() { return owner.f.Touch() && owner.abort == 0 && owner.f.current == owner.root.vmcs01 &&
        IsNativeVmEntryControlValid(owner.f.entry, owner.root.owner, owner.root.vmcs01); }
    u64 Pending() const { return owner.f.pending; }
    u64 Claim() { return owner.f.Claim(); }
    bool Read(u32 field, u64& value) { return owner.f.Read(field, value); }
    bool Write(u32 field, u64 value) { return owner.f.Write(field, value); }
};

void CheckPendingDeferral(TestState& test) {
    Fixture invalid_backend;
    invalid_backend.mapping_status = NativeHandoffMappingStatus::BackendFailure;
    Check(test, "a failed mapping backend or lost mapping identity is quarantined without a deferral or token consumption",
        invalid_backend.Mark() == Decision::Invalid && invalid_backend.request == 1 && invalid_backend.consumed == 0 &&
        invalid_backend.resumes == 0 && invalid_backend.abort == 1 && invalid_backend.f.writes.empty());
    Fixture during;
    during.during_mapping = true;
    Check(test, "an NMI arriving during mapping checks retains its latch and stops token consumption before a native handoff",
        during.Mark() == Decision::Defer && during.request == 1 && during.f.pending == 1 && during.f.claims == 0 && during.resumes == 1);
    for (const auto status : {NativeHandoffMappingStatus::Identity, NativeHandoffMappingStatus::InvalidInput,
        NativeHandoffMappingStatus::BackendFailure, static_cast<NativeHandoffMappingStatus>(~0U)}) {
        Fixture corrupt;
        corrupt.mapping_status = status;
        Check(test, "invalid backend identity or unknown mapping results never fall back to an ordinary resume",
            corrupt.Mark() == Decision::Invalid && corrupt.consumed == 0 && corrupt.resumes == 0 && corrupt.request == 1 &&
            corrupt.f.writes.empty(), std::to_string(static_cast<u32>(status)));
    }
    for (const auto status : {NativeHandoffMappingStatus::Unsupported, NativeHandoffMappingStatus::Unmapped,
        NativeHandoffMappingStatus::Permission, NativeHandoffMappingStatus::Cache, NativeHandoffMappingStatus::PhysicalMismatch,
        NativeHandoffMappingStatus::Changed}) {
        Fixture unavailable;
        unavailable.mapping_status = status;
        Check(test, "legitimate unsupported absent or changed mappings retain authorization and defer with one retirement",
            unavailable.Mark() == Decision::Defer && unavailable.request == 1 && unavailable.consumed == 0 &&
            unavailable.resumes == 1 && unavailable.ctx_rip == 0x1003, std::to_string(static_cast<u32>(status)));
    }
    Fixture unmapped;
    unmapped.mappings = false;
    Check(test, "an unproven native transition mapping defers before consuming stop authorization or writing a guest spill",
        unmapped.Mark() == Decision::Defer && unmapped.request == 1 && unmapped.consumed == 0 &&
        unmapped.resumes == 1 && unmapped.ctx_rip == 0x1003 && unmapped.f.pending == 0);
    for (u32 arrival = 0; arrival < 5; ++arrival) {
        Fixture t;
        if (arrival == 0) t.Latch();
        if (arrival == 1 || arrival == 2) t.arrival_read = arrival;
        if (arrival == 3) t.before_consume = true;
        if (arrival == 4) t.after_consume = true;
        const auto gprs = t.gprs; const auto xstate = t.xstate;
        const auto generation = t.f.model.cpu.generation;
        const auto result = t.Mark();
        Check(test, "a real late NMI at every marker prefix defers with the same authorization and one retired VMCALL RIP",
            t.ready && result == Decision::Defer && t.request == 1 && t.abort == 0 && !t.native_restore && t.resumes == 1 &&
            t.ctx_rip == 0x1003 && t.f.fields[kVmcsFieldGuestRip] == 0x1003 && t.ctx_rsp == 0x4000 &&
            t.ctx_flags == 0x202 && t.f.pending == 1 && t.f.claims == 0 && t.gprs == gprs && t.xstate == xstate &&
            t.f.model.cpu.generation == generation && t.f.entry.phase == NativeVmEntryPhase::Root01 &&
            ClassifyNativeStopReturn({static_cast<u32>(t.request), true, false, false, true}) == NativeStopReturnDisposition::Deferred &&
            t.restored == (arrival == 4 ? 1U : 0U));
        DeliveryOps ops{t};
        const auto prepared = PrepareNativeNmiWindow(ops, t.f.delivery, t.root);
        Check(test, "the deferred frame reaches the actual root NMI preparation without consuming a second unload instruction",
            result == Decision::Defer && prepared == NativeNmiDeliveryResult::Armed && t.f.claims == 1 && t.f.pending == 0 &&
            t.f.fields[kVmcsFieldVmentryIntrInfo] == 0x80000202U && t.f.delivery.phase == NativeNmiDeliveryPhase::Armed &&
            t.f.fields[kVmcsFieldGuestRip] == 0x1003 && t.request == 1);
        t.Latch();
        t.f.fields[kVmcsFieldVmentryIntrInfo] &= ~(1ULL << 31);
        t.f.fields[kVmcsFieldVmExitIntrInfo] = 0; t.f.fields[kVmcsFieldVmExitIdtVectoringInfo] = 0;
        Check(test, "a later normal root entry acknowledges only the old NMI attempt and retains a newly latched event",
            prepared == NativeNmiDeliveryResult::Armed &&
            ObserveNativeNmiDelivery(ops, t.f.delivery, t.root, 10) == NativeNmiDeliveryResult::Delivered &&
            t.f.pending == 1 && t.f.claims == 1 && t.f.delivery.phase == NativeNmiDeliveryPhase::Idle && t.ctx_rip == 0x1003);
    }
    Fixture clean;
    const auto gprs = clean.gprs;
    Check(test, "an authorized empty marker proceeds once without changing the native frame or GPRs",
        clean.Mark() == Decision::Proceed && clean.request == 0 && clean.consumed == 1 && clean.resumes == 0 &&
        clean.f.writes.empty() && clean.abort == 1 && clean.gprs == gprs &&
        ClassifyNativeStopReturn({0, true, false, false, true}) == NativeStopReturnDisposition::Unresolved &&
        clean.Mark() == Decision::Invalid && clean.consumed == 1);
}

void CheckRetirement(TestState& test) {
    for (const bool btf : {false, true}) {
        Fixture t;
        t.ctx_flags = t.source.original.rflags = 0x10303;
        t.source.original.debugctl = btf ? 2 : 0;
        t.f.fields[kVmcsFieldGuestRflags] = t.ctx_flags;
        t.f.fields[kVmcsFieldGuestInterruptibilityInfo] = 2;
        t.Latch();
        Check(test, "late teardown deferral clears RF and shadow once preserving arithmetic flags and correct TF BTF retirement",
            t.Mark() == Decision::Defer && t.ctx_rip == 0x1003 && t.ctx_flags == 0x303 &&
            t.f.fields[kVmcsFieldGuestInterruptibilityInfo] == 0 &&
            t.f.fields[kVmcsFieldGuestPendingDebugExceptions] == (btf ? 0U : 0x4000U));
    }
    for (u32 fault = 0; fault < 6; ++fault) {
        Fixture t;
        t.Latch();
        if (fault == 0) t.source.original.rip = t.ctx_rip;
        if (fault == 1) t.source.original.instruction_length = 0;
        if (fault == 2) ++t.f.fields[kVmcsFieldGuestRip];
        if (fault == 3) ++t.f.fields[kVmcsFieldGuestRsp];
        if (fault == 4) ++t.f.fields[kVmcsFieldGuestRflags];
        if (fault == 5) t.source.original.update_vmx_status = true;
        Check(test, "a stale or already advanced retirement input cannot advance RIP again or authorize deferred VM entry",
            t.Mark() == Decision::Invalid && t.request == 1 && t.abort == 1 && t.f.writes.empty() && t.resumes == 0,
            std::to_string(fault));
    }
}

void CheckInvalidState(TestState& test) {
    for (u32 fault = 0; fault < 14; ++fault) {
        Fixture t;
        t.Latch();
        if (fault == 0) t.authorized = false;
        if (fault == 1) t.request = 0;
        if (fault == 2) t.execution = false;
        if (fault == 3) ++t.f.capture.signature;
        if (fault == 4) t.f.pending = 2;
        if (fault == 5) t.f.delivery.phase = NativeNmiDeliveryPhase::Failed;
        if (fault == 6) t.f.delivery.window_armed = 1;
        if (fault == 7) t.f.kick.phase = NativeNmiKickPhase::Failed;
        if (fault == 8) t.f.injection.phase = NativeNmiInjectionPhase::Claimed;
        if (fault == 9) ++t.f.kick.binding.owner;
        if (fault == 10) ++t.f.entry.sequence;
        if (fault == 11) t.f.current = t.f.binding.vmcs02;
        if (fault == 12) t.f.injection.reserved[0] = 1;
        if (fault == 13) t.f.kick.step_capture = 1;
        Check(test, "pending cannot conceal missing authorization foreign ownership failed journals or an unsafe execution state",
            t.Mark() == Decision::Invalid && t.abort == 1 && t.resumes == 0 && t.f.writes.empty(), std::to_string(fault));
    }
    Fixture orphan;
    orphan.f.kick.step_capture = 1;
    Check(test, "an idle kick with an orphan step receipt is neither healthy nor releasable",
        !CanReleaseNativeNmiKick(orphan.f.kick, orphan.f.binding) && orphan.Events() == NmiState::Invalid);
    Fixture restore_failed;
    restore_failed.after_consume = true; restore_failed.fail_restore = true;
    Check(test, "a consumed token that cannot be restored never authorizes deferral",
        restore_failed.Mark() == Decision::Invalid && restore_failed.request == 0 && restore_failed.abort == 1 && restore_failed.resumes == 0);
}

void CheckFailures(TestState& test) {
    Fixture baseline;
    baseline.Latch();
    const bool ready = baseline.Mark() == Decision::Defer;
    const u32 count = baseline.f.calls;
    for (u32 call = 1; call <= count; ++call) {
        Fixture t;
        t.Latch(); t.f.ResetIo(call);
        Check(test, "every marker and deferred retirement callback failure preserves the NMI and refuses a resume decision",
            ready && t.Mark() == Decision::Invalid && t.request == 1 && t.f.pending == 1 && t.consumed == 0 &&
            t.f.claims == 0, std::to_string(call));
    }
}

void CheckAsmAndWiring(const fs::path& root, TestState& test) {
    for (const u64 value : {0ULL, 1ULL, 2ULL, 3ULL, 0x100000002ULL, ~0ULL}) {
        const u64 expected = value == 1 || value == 2 ? value : 0;
        Check(test, "the real teardown decision dispatch recognizes only full-width Proceed and Defer values",
            HvTestTeardownDecision(value) == expected);
    }
    std::array<u64, 2> stack{};
    HvTestTeardownStack(stack.data());
    Check(test, "the shared deferred stack operation restores the original host frame before common entry code",
        stack[0] != 0 && stack[0] == stack[1]);
    const auto source = ReadText(root / "src/vmx/native_teardown.cpp", test);
    Check(test, "the production teardown marker uses shared retirement and validates the stop source before consuming authorization",
        Contains(source, "CommitNativeTeardownMarker") && Contains(source, "CommitNativeDeferredUnload") &&
        Contains(source, "LastGuestRip") && Contains(source, "TeardownRequest") && Contains(source, "MarkCurrentVcpuTearingDown"));
    Check(test, "the production marker checks target and owned transition mappings before native teardown",
        Contains(source, "ValidateNativeTeardownMappings"));
}
}  // namespace
void RunNativeTeardownContract(const fs::path& root, TestState& test) {
    CheckPendingDeferral(test); CheckRetirement(test); CheckInvalidState(test); CheckFailures(test); CheckAsmAndWiring(root, test);
}
}  // namespace knhv_tests
