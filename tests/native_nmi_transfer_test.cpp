#include "test_support.h"
#include "native_nmi_injection_fixture.h"
#include "knhv_native_nmi_transfer.h"
#include "knhv_native_reflection_commit.h"
#include "../src/nested/nested_internal.h"

namespace knhv_tests {
namespace {
using namespace knhv;
using nmi_injection_tests::InjectionFixture;

void InterruptedDelivery(InjectionFixture& f, u32 reason = 9) {
    // an interrupted entry retains the pre-delivery registers and real NMI block
    f.physical = {};
    f.live_serial = 2;
    f.physical.status = NativeVmexitStatus::Success;
    f.physical.raw_reason = reason;
    f.physical.physical_entry_known = true;
    f.physical.physical_entry_controls = 0x200;
    f.physical.metadata.Put(kVmcsFieldExitReason, reason);
    f.physical.metadata.Put(kVmcsFieldVmExitIntrInfo, reason == 0 ? 0x80000B0D : 0);
    if (reason == 0) f.physical.metadata.Put(kVmcsFieldVmExitIntrErrorCode, 0);
    f.physical.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0x80000202);
    f.physical.metadata.Put(kVmcsFieldExitQualification, reason == 9 ? 3ULL << 30 : 0);
    if (reason == 48 || reason == 49) f.physical.metadata.Put(kVmcsFieldGuestPhysicalAddress, 0xAA00);
    for (const u32 field : {kVmcsFieldGuestInterruptibilityInfo, kVmcsFieldGuestActivityState,
        kVmcsFieldGuestPendingDebugExceptions, kVmcsFieldGuestRflags, kVmcsFieldGuestRip,
        kVmcsFieldGuestCr0, kVmcsFieldGuestDebugctl, kVmcsFieldGuestEfer, kVmcsFieldGuestRsp})
        f.physical.guest.Put(field, f.fields[field]);
    f.fields[kVmcsFieldVmentryIntrInfo] &= ~(1ULL << 31);
}

void CheckObserveTransfer(TestState& test) {
    InjectionFixture f;
    const bool ready = f.Begin() && f.Publish() && f.AckFence();
    InterruptedDelivery(f);
    const auto result = ObserveNativeNmiInjection(f, f.injection, f.binding, f.physical, f.live_serial);
    Check(test, "an interrupted N0 injection holds its origin while L1-owned task-gate vectoring awaits real reflection",
        ready && result == NativeNmiInjectionResult::Transfer &&
        f.injection.phase == NativeNmiInjectionPhase::TransferPending &&
        f.injection.origin_capture == 1 && f.injection.last_capture == 2 && !f.Release());
}

struct TransferFixture {
    NativeNmiTransferPolicy policy{{1U << 13, 0, 0}, kNestedSecondaryEnableEpt};
    const std::unique_ptr<InjectionFixture> storage = std::make_unique<InjectionFixture>(policy.exceptions);
    InjectionFixture& f = *storage;
    NativeReflectionCommitState commit{};
    NativeReflectionPlan reflection{};
    NativeVmcsImage update{};
    std::vector<u32> host_reads;
    bool fail_proof = false;

    explicit TransferFixture(const NativeExceptionPolicy& exceptions = {1U << 13, 0, 0}) :
        policy{exceptions, kNestedSecondaryEnableEpt} {}

    static bool Frozen(void* context, u32 field, u64& value) {
        const auto& frozen = *static_cast<NestedVmcs12*>(context);
        const auto* rule = nested_internal::FindFieldRule(field);
        if (rule == nullptr) return false;
        value = frozen.fields[nested_internal::FieldIndex(rule)];
        return true;
    }
    bool Start(u32 reason = 0, bool late = false) {
        f.late_pending = late;
        if (!f.Begin() || !f.Publish() || !f.AckFence()) return false;
        InterruptedDelivery(f, reason);
        return true;
    }
    bool Observe() {
        return ObserveNativeNmiInjection(f, f.injection, f.binding, f.physical, f.live_serial, policy) == NativeNmiInjectionResult::Transfer &&
            ObserveNativeNmiKick(f, f.kick, f.binding, f.physical, f.live_serial) == NativeNmiKickResult::Idle;
    }
    bool Build(const NativeVmexitCapture* capture = nullptr, u32 timer_save = 0) {
        const auto& actual = capture == nullptr ? f.physical : *capture;
        f.runtime.Put(kVmcsFieldCr0GuestHostMask, 0); f.runtime.Put(kVmcsFieldCr0ReadShadow, 0);
        const u32 controls = (1U << 9) | (1U << 19) | (1U << 21) | timer_save;
        const NativeVmexitUpdateSource source{&f.owner.frozen, Frozen, &f.runtime, controls, 0, 0, true};
        if (BuildNativeVmexitUpdate12(actual, source, update) != NativeVmexitStatus::Success) return false;
        NativeHost12Result host{};
        host.status = NativeHost12Status::Valid; host.exit_controls = controls;
        for (const u32 field : {kVmcsFieldHostEsSelector, kVmcsFieldHostSsSelector, kVmcsFieldHostDsSelector,
            kVmcsFieldHostFsSelector, kVmcsFieldHostGsSelector, kVmcsFieldHostFsBase, kVmcsFieldHostGsBase,
            kVmcsFieldHostTrBase, kVmcsFieldHostGdtrBase, kVmcsFieldHostIdtrBase,
            kVmcsFieldHostSysenterCs, kVmcsFieldHostSysenterEsp, kVmcsFieldHostSysenterEip}) host.state.Put(field, 0);
        host.state.Put(kVmcsFieldHostCsSelector, 0x10); host.state.Put(kVmcsFieldHostTrSelector, 0x40);
        host.state.Put(kVmcsFieldHostCr0, 0x80010031); host.state.Put(kVmcsFieldHostCr3, 0x1000);
        host.state.Put(kVmcsFieldHostCr4, 0x2020); host.state.Put(kVmcsFieldHostRip, 0x7000);
        host.state.Put(kVmcsFieldHostRsp, 0x8000); host.state.Put(kVmcsFieldHostPat, 0x0007040600070406ULL);
        host.state.Put(kVmcsFieldHostEfer, 0xD01);
        NativeVmcsImage source01{};
        source01.Put(kVmcsFieldEntryControls, 0x200); source01.Put(kVmcsFieldExitControls, controls);
        for (const u32 field : {kVmcsFieldCr0GuestHostMask, kVmcsFieldCr4GuestHostMask,
            kVmcsFieldCr0ReadShadow, kVmcsFieldCr4ReadShadow}) source01.Put(field, 0);
        VmxCapabilitySample caps{};
        caps.entry_controls.allowed_one = 0xFFEFFFFF; caps.cr0_fixed1 = 0xFFFFFFFF; caps.cr4_fixed1 = 0xFFFFFFFF;
        f.initial.virtual_exit = controls;
        f.initial.virtual_pin = f.kick.timer_mode == 1 ? f.kick.virtual_pin : 0x16;
        const NativeReflectionInput input{&host, &actual, &source01, &f.initial, &caps,
            {0x80010031, 0x1000, 0x2020, true}, 48};
        return BuildNativeReflectionPlan(input, reflection) == NativeReflectionStatus::Success;
    }
    bool Reflect(const NativeVmexitCapture* capture = nullptr, u32 timer_save = 0) {
        if (!Build(capture, timer_save)) return false;
        const NativeReflectionCommitInput input{&f.owner, &f.ticket, capture == nullptr ? &f.physical : capture, &update, &reflection,
            f.binding.vmcs01, f.binding.vmcs02, f.live_serial};
        return CommitNativeReflection(*this, input, commit);
    }
    bool ReadCurrent(u64& value) { return f.ReadCurrent(value); }
    bool Read(u32 field, u64& value) { host_reads.push_back(field); return f.Read(field, value); }
    bool ReadField(u32 field, u64& value) { return f.Read(field, value); }
    bool WriteField(u32 field, u64 value) { return f.Write(field, value); }
    bool Restore01() { f.current = f.binding.vmcs01; f.launched = false; return f.Touch(); }
    bool RestoreControl(u64 current, u64 sequence) { return f.Touch() && RestoreNativeVmEntryControl(f.entry, current, sequence); }
    bool CommitContext(const NativeVmcsImage& image) { f.context = image; return f.Touch(); }
    bool Saved() const {
        for (u32 index = 0; index < f.physical.metadata.count; ++index) {
            const auto& field = f.physical.metadata.fields[index];
            u64 value = 0;
            if (!ReadNestedVmcsField(&f.model.cpu, field.field, &value) || value != field.value) return false;
        }
        return true;
    }
    bool TransferReflectionComplete(u64 sequence, u64 serial) {
        return f.Touch() && !fail_proof && commit.finished && commit.source_serial == serial && f.live_serial == serial &&
            f.entry.phase == NativeVmEntryPhase::Root01 && f.entry.sequence == sequence && sequence == f.ticket.sequence &&
            IsNativeVmEntryControlValid(f.entry, f.binding.owner, f.binding.vmcs01) && !f.owner.pending && !f.owner.quarantined &&
            f.model.cpu.generation == f.binding.model_generation + 1 && f.model.cpu.l2_running == 0 && Saved();
    }
    bool ReflectionComplete(u64 sequence, u64 serial) {
        return f.Touch() && !fail_proof && commit.finished && commit.source_serial == serial && f.live_serial == serial &&
            f.entry.phase == NativeVmEntryPhase::Root01 && f.entry.sequence == sequence && sequence == f.ticket.sequence &&
            IsNativeVmEntryControlValid(f.entry, f.binding.owner, f.binding.vmcs01) && !f.owner.pending && !f.owner.quarantined &&
            f.model.cpu.generation == f.binding.model_generation + 1 && f.model.cpu.l2_running == 0 &&
            IsNativeNmiBoundaryReason(f.kick, f.physical);
    }
    bool Mark() { return MarkNativeNmiInjectionTransferred(*this, f.injection, f.binding, f.physical, f.live_serial, policy); }
    void HostExit(u32 reason = 10) {
        f.fields[kVmcsFieldExitReason] = reason;
        f.fields[kVmcsFieldVmExitIntrInfo] = 0;
        f.fields[kVmcsFieldVmExitIdtVectoringInfo] = 0;
        host_reads.clear(); f.ResetIo();
    }
    NativeNmiInjectionResult Confirm() {
        return ConfirmNativeNmiTransferHostEntry(*this, f.injection, f.binding, f.physical, f.live_serial, policy);
    }
};

void CheckTimerN1Reflection(TestState& test) {
    for (const bool save : {false, true}) {
        for (const u32 remaining : {0U, 1U, 0xFFFFFFFFU}) {
            TransferFixture t;
            auto& f = t.f;
            bool ready = f.Timer(remaining, true, save) &&
                PrepareNativeNmiKick(f, f.kick, f.binding) == NativeNmiKickResult::Armed;
            f.Exit(37, 1);
            ready = ready && ObserveNativeNmiKick(f, f.kick, f.binding, f.physical, 1) == NativeNmiKickResult::Reflect;
            NativeVmexitCapture projected{};
            ready = ready && BuildNativeNmiKickReflection(f.kick, f.binding, f.physical, 1, projected);
            const bool proof = ready && MatchNativeNmiKickProjection(f.kick, f.binding, f.physical, 1, projected);
            ready = ready && t.Reflect(&projected, save ? kNativeNmiSaveTimer : 0) &&
                MarkNativeNmiKickReflected(t, f.kick, f.binding, 1);
            u64 count = ~u64{0}, reason = ~u64{0}, event = 0;
            const bool saved = ReadNestedVmcsField(&f.model.cpu, kNativeNmiTimerField, &count);
            ReadNestedVmcsField(&f.model.cpu, kVmcsFieldExitReason, &reason);
            ReadNestedVmcsField(&f.model.cpu, kVmcsFieldVmExitIntrInfo, &event);
            Check(test, "an N1 timer MTF proof reflects the NMI through the real HOST12 commit and honors virtual timer SAVE",
                ready && proof && f.physical.raw_reason == 37 && projected.raw_reason == 0 &&
                reason == 0 && event == 0x80000202U && saved && count == (save ? remaining : 0) &&
                f.pending == 0 && f.claims == 1 && f.kick.phase == NativeNmiKickPhase::Reflected &&
                f.kick.remaining_timer == remaining && f.kick.timer_capture == 1,
                std::to_string(save) + ":" + std::to_string(remaining) +
                    ":proof=" + std::to_string(proof) + ":update=" + std::to_string(t.update.count) +
                    ":reflection=" + std::to_string(static_cast<u32>(t.reflection.status)) +
                    ":field=" + std::to_string(t.reflection.failure_field) +
                    ":commit=" + std::to_string(static_cast<u32>(t.commit.step)) +
                    ":phase=" + std::to_string(static_cast<u32>(f.kick.phase)) +
                    ":saved=" + std::to_string(saved) + ":count=" + std::to_string(count));
            t.HostExit();
            Check(test, "the first normal HOST01 receipt retires an N1 MTF projection without losing its timer capture",
                ready && ConfirmNativeNmiKickHostEntry(t, f.kick, f.binding) &&
                f.kick.phase == NativeNmiKickPhase::Idle && f.kick.claimed_capture == 0 &&
                f.kick.mtf_fence == 0 && f.kick.displaced_event == 0 &&
                f.kick.remaining_timer == remaining && f.kick.timer_capture == 1 && f.pending == 0);
        }
    }
}

void CheckTransferCycle(TestState& test) {
    for (const u32 reason : {0U, 48U, 49U}) {
        for (const u32 undefined : {0U, 0x1000U}) {
            TransferFixture t;
            auto& f = t.f;
            bool ready = t.Start(reason, true);
            f.physical.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0x80000202U | undefined);
            const auto original = f.physical;
            ready = ready && t.Observe();
            Check(test, "interrupted injection disarms the ACK timer while retaining its origin and a newly pending NMI",
                ready && f.kick.phase == NativeNmiKickPhase::Idle && f.fields[kVmcsFieldPinControls] == 0x16 &&
                f.injection.phase == NativeNmiInjectionPhase::TransferPending && f.injection.origin_capture == 1 && f.pending == 1);
            ready = ready && t.Reflect() && t.Mark();
            u64 rip = 0, rsp = 0, flags = 0, blocking = 0, vectoring = 0;
            ReadNestedVmcsField(&f.model.cpu, kVmcsFieldVmExitIdtVectoringInfo, &vectoring);
            ReadNestedVmcsField(&f.model.cpu, kVmcsFieldGuestRip, &rip);
            ReadNestedVmcsField(&f.model.cpu, kVmcsFieldGuestRsp, &rsp);
            ReadNestedVmcsField(&f.model.cpu, kVmcsFieldGuestRflags, &flags);
            t.reflection.image.Get(kVmcsFieldGuestInterruptibilityInfo, blocking);
            Check(test, "real update HOST12 build and reflection retain the physical cause vectoring and pre-delivery state",
                ready && t.Saved() && f.physical.raw_reason == original.raw_reason && vectoring == (0x80000202U | undefined) &&
                rip == 0x1000 && rsp == 0x4000 && flags == 0x10302 && blocking == 8 && t.commit.source_serial == 2 &&
                f.injection.phase == NativeNmiInjectionPhase::Transferred && f.injection.origin_capture == 1 && !f.Release());
            t.HostExit();
            Check(test, "the first normal01 entry confirms transfer without claiming that L2 delivery completed or clearing new pending",
                ready && t.Confirm() == NativeNmiInjectionResult::Transferred && f.injection.phase == NativeNmiInjectionPhase::Idle &&
                f.injection.origin_capture == 0 && f.injection.last_capture == 2 && f.pending == 1 && f.claims == 1 &&
                f.model.cpu.generation == f.binding.model_generation + 1 && t.host_reads.front() == kVmcsFieldExitReason);
        }
    }
}

void CheckTransferSources(TestState& test) {
    for (u32 fault = 0; fault < 17; ++fault) {
        TransferFixture t;
        auto& f = t.f;
        const bool ready = t.Start(fault >= 11 && fault <= 13 ? 48 : 0);
        if (fault == 0) t.policy.exceptions.bitmap = 0;
        if (fault == 1 || fault == 2) {
            f.physical.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000B08);
            t.policy.exceptions.bitmap = fault == 2 ? 1U << 8 : 0;
        }
        if (fault >= 3 && fault <= 6) f.physical.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo,
            fault == 3 ? 0x80000A02 : fault == 4 ? 0x80002202 : fault == 5 ? 0x80004202 : 0x80000203);
        if (fault == 7) f.physical.metadata.Put(kVmcsFieldExitReason, 10);
        if (fault == 8) f.physical.guest.count = 0;
        if (fault == 9) f.current = f.binding.vmcs01;
        if (fault == 10) f.fields[kVmcsFieldVmentryIntrInfo] = 0x80000202;
        if (fault == 11) t.policy.secondary = 0;
        if (fault == 12) --f.physical.metadata.count;
        if (fault == 13) f.physical.metadata.Put(kVmcsFieldExitQualification, 0x80);
        if (fault == 14) ++f.injection.binding.epoch;
        if (fault == 15) ++f.injection.binding.model_generation;
        if (fault == 16) f.live_serial = 1;
        Check(test, "invalid cause vectoring ownership current VMCS event and binding cannot transfer an interrupted NMI",
            ready && ObserveNativeNmiInjection(f, f.injection, f.binding, f.physical, f.live_serial, t.policy) == NativeNmiInjectionResult::Failed &&
            f.injection.origin_capture == 1 && !f.Release(), std::to_string(fault));
    }
    TransferFixture t;
    bool ready = t.Start();
    t.policy.exceptions = {0, 1, 0};
    t.f.physical.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000B0E);
    t.f.physical.metadata.Put(kVmcsFieldVmExitIntrErrorCode, 1);
    Check(test, "PF vectoring uses the mask comparison even when bitmap bit14 is clear",
        ready && IsNativeNmiVectoringCapture(t.f.physical, t.policy));
    for (const u32 reason : {10U, 31U, 32U, 37U, 52U}) {
        InjectionFixture f;
        InterruptedDelivery(f, reason);
        Check(test, "a CPUID MSR MTF or timer exit cannot claim to have interrupted NMI delivery",
            !IsNativeNmiVectoringCapture(f.physical, t.policy));
    }
}

void CheckPfTransfer(TestState& test) {
    for (const u32 bitmap : {0U, 1U}) {
        for (const u32 error : {0U, 1U}) {
            TransferFixture t({bitmap << 14, 1, 0});
            auto& f = t.f;
            bool ready = t.Start();
            f.physical.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000B0E);
            f.physical.metadata.Put(kVmcsFieldVmExitIntrErrorCode, error);
            f.physical.metadata.Put(kVmcsFieldExitQualification, 0xABC000);
            const bool intercepted = (bitmap != 0) == (error == 0);
            const auto result = ObserveNativeNmiInjection(f, f.injection, f.binding, f.physical, f.live_serial, t.policy);
            if (!intercepted) {
                Check(test, "a PF outside the frozen interception policy retains the interrupted NMI for L0 recovery",
                    ready && result == NativeNmiInjectionResult::Failed && f.injection.origin_capture == 1 && !f.Release());
                continue;
            }
            ready = ready && result == NativeNmiInjectionResult::Transfer &&
                ObserveNativeNmiKick(f, f.kick, f.binding, f.physical, f.live_serial) == NativeNmiKickResult::Idle &&
                t.Reflect() && t.Mark();
            u64 saved_error = ~u64{0}, qualification = 0;
            ReadNestedVmcsField(&f.model.cpu, kVmcsFieldVmExitIntrErrorCode, &saved_error);
            ReadNestedVmcsField(&f.model.cpu, kVmcsFieldExitQualification, &qualification);
            t.HostExit();
            Check(test, "an intercepted PF completes real transfer with its original error and linear qualification",
                ready && saved_error == error && qualification == 0xABC000 && t.Confirm() == NativeNmiInjectionResult::Transferred &&
                f.injection.origin_capture == 0 && f.model.cpu.generation == f.binding.model_generation + 1);
        }
    }
}

void CheckHostConfirmation(TestState& test) {
    for (u32 fault = 0; fault < 11; ++fault) {
        TransferFixture t;
        auto& f = t.f;
        const bool ready = t.Start() && t.Observe() && t.Reflect() && t.Mark();
        t.HostExit(fault < 4 ? std::array<u32, 4>{2, 33, 34, 41}[fault] : 10);
        if (fault == 4) f.fields[kVmcsFieldVmExitIdtVectoringInfo] = 0x80000202;
        if (fault == 5 || fault == 6) {
            f.fields[kVmcsFieldExitReason] = 0;
            f.fields[kVmcsFieldVmExitIntrInfo] = fault == 5 ? 0 : 0x80000B08;
        }
        if (fault == 7) f.fields[kVmcsFieldExitReason] |= 1ULL << 32;
        if (fault == 8) ++f.model.cpu.generation;
        if (fault == 9) t.commit.source_serial = 1;
        if (fault == 10) f.current = f.binding.vmcs02;
        Check(test, "an incomplete failed vectoring or stale first01 exit cannot release transferred NMI ownership",
            ready && t.Confirm() == NativeNmiInjectionResult::Failed && f.injection.origin_capture == 1 && !f.Release(), std::to_string(fault));
    }
}

void CheckTransferReceipts(TestState& test) {
    for (u32 fault = 0; fault < 10; ++fault) {
        TransferFixture t;
        auto& f = t.f;
        bool ready = t.Start() && t.Observe();
        if (fault != 0) ready = ready && t.Reflect();
        if (fault == 1) t.commit.source_serial = 1;
        if (fault == 2) ++f.model.cpu.generation;
        if (fault == 3) ++f.entry.sequence;
        if (fault == 4) f.current = f.binding.vmcs02;
        if (fault == 5) f.physical.metadata.Put(kVmcsFieldExitQualification, 1);
        if (fault == 6) f.injection.last_capture = 3;
        if (fault == 7) t.fail_proof = true;
        if (fault == 8) f.owner.quarantined = true;
        if (fault == 9) t.commit.finished = false;
        Check(test, "a stale incomplete changed or unbound reflection cannot mark transfer complete",
            ready && !t.Mark() && f.injection.origin_capture == 1 && !f.Release(), std::to_string(fault));
    }
    TransferFixture failed_entry;
    auto& f = failed_entry.f;
    bool ready = failed_entry.Start() && failed_entry.Observe() && failed_entry.Reflect() && failed_entry.Mark();
    failed_entry.HostExit(0x80000021U);
    f.fields.erase(kVmcsFieldVmExitIntrInfo); f.fields.erase(kVmcsFieldVmExitIdtVectoringInfo);
    Check(test, "a new01 entry failure keeps transfer ownership without reading undefined guest or event fields",
        ready && failed_entry.Confirm() == NativeNmiInjectionResult::Incomplete && failed_entry.host_reads.size() == 1 &&
        failed_entry.host_reads.front() == kVmcsFieldExitReason && f.injection.origin_capture == 1 && !f.Release());
    for (u32 stage = 0; stage < 2; ++stage) {
        TransferFixture baseline;
        ready = baseline.Start() && baseline.Observe() && baseline.Reflect();
        if (stage == 1) ready = ready && baseline.Mark();
        baseline.HostExit();
        const bool success = stage == 0 ? baseline.Mark() : baseline.Confirm() == NativeNmiInjectionResult::Transferred;
        const auto count = baseline.f.calls;
        for (u32 call = 1; call <= count; ++call) {
            TransferFixture t;
            bool prepared = t.Start() && t.Observe() && t.Reflect();
            if (stage == 1) prepared = prepared && t.Mark();
            t.HostExit(); t.f.ResetIo(call);
            const bool result = stage == 0 ? t.Mark() : t.Confirm() == NativeNmiInjectionResult::Transferred;
            Check(test, "every transfer mark and host confirmation callback failure holds the original receipt",
                ready && success && prepared && !result && t.f.injection.origin_capture == 1 && !t.f.Release(),
                std::to_string(stage) + ":" + std::to_string(call));
        }
    }
}
}  // namespace
void RunNativeNmiTransferContract(TestState& test) {
    CheckTimerN1Reflection(test);
    CheckObserveTransfer(test); CheckTransferCycle(test); CheckTransferSources(test);
    CheckPfTransfer(test); CheckHostConfirmation(test); CheckTransferReceipts(test);
}
}  // namespace knhv_tests
