#include "test_support.h"
#include "knhv_native_handoff.h"
#include "knhv_native_restore.h"
#include <array>

extern "C" bool HvTestNativeHandoffLoad(knhv::NativeHandoffState*, knhv::u64 frame, knhv::u64* output);
extern "C" knhv::u32 HvTestNativeHandoffOff(knhv::NativeHandoffState*, knhv::u64 attempt, knhv::u64 flags);
extern "C" knhv::u32 HvTestNativeHandoffCr4(knhv::NativeHandoffState*, knhv::u64 attempt,
    knhv::u64 actual, knhv::u64 expected);

namespace knhv_tests {
namespace {
using namespace knhv;
struct Fixture {
    NativeHandoffState handoff{};
    NativeHandoffBinding id{0x1000, 0x8000, 0x4000, 7, 0, 2};
    u64 raw = 0x3726F8, shadow = 0;
    u32 reads = 0, fail_read = 0;
    bool identity = true;
    Fixture() { (void)BeginNativeHandoff(handoff, id); id.sequence = 7; }
    bool Identity(bool consumed, bool resumed) const { return identity && consumed && !resumed; }
    bool ReadCurrent(u64& current) { current = id.vmcs01; return ++reads != fail_read; }
    bool ReadField(u32 field, u64& value) {
        if (++reads == fail_read) return false;
        if (field == kVmcsFieldGuestCr4) value = raw;
        else if (field == kVmcsFieldCr4GuestHostMask) value = kCr4Vmxe;
        else if (field == kVmcsFieldCr4ReadShadow) value = shadow;
        else return false;
        return true;
    }
    bool Seal() {
        if (handoff.phase == NativeHandoffPhase::Armed && !BindNativeHandoffRoot(handoff, id)) return false;
        return CaptureNativeHandoff(*this, handoff, id, raw);
    }
    bool Restore() { return HvTestNativeHandoffCr4(&handoff, id.attempt, handoff.target_cr4, handoff.target_cr4) == 1; }
};

void ViewsAndReceipts(TestState& state) {
    for (const u64 shadow : {u64{0}, kCr4Vmxe, ~u64{0}, ~kCr4Vmxe}) {
        Fixture f; f.shadow = shadow;
        const u64 raw = f.raw, expected = ResolveVirtualCr4(raw, kCr4Vmxe, shadow);
        Check(state, "same attempt captures actual raw mask shadow without rewriting raw diagnostic state",
            f.Seal() && f.reads == 4 && f.raw == raw && f.handoff.raw_cr4 == raw &&
            f.handoff.mask == kCr4Vmxe && f.handoff.shadow == shadow && f.handoff.target_cr4 == expected);
        std::array<u64, 2> loaded{};
        Check(state, "production ASM stages the sealed virtual CR4 and bound attempt",
            HvTestNativeHandoffLoad(&f.handoff, f.id.frame, loaded.data()) && loaded[0] == expected && loaded[1] == f.id.attempt);
        Check(state, "a seal and VMCLEAR alone do not establish VMXOFF or returned execution",
            !IsNativeHandoffOff(f.handoff, f.id, expected) && !IsNativeHandoffReturned(f.handoff, f.id));
        Check(state, "production ASM publishes only after a successful mock VMXOFF result",
            HvTestNativeHandoffOff(&f.handoff, f.id.attempt, 0) == 1 &&
            f.handoff.phase == NativeHandoffPhase::Off && f.handoff.completed_attempt == f.id.attempt &&
            (f.handoff.vmxoff_flags & 0x41U) == 0 && IsNativeHandoffOff(f.handoff, f.id, expected));
        Check(state, "Off before HvCall returns cannot authorize resource reclamation",
            !IsNativeHandoffReturned(f.handoff, f.id));
        Check(state, "VMXOFF success alone cannot replace the applied CR4 evidence",
            ClassifyNativeStopReturn({0, false, true, (expected & kCr4Vmxe) != 0, true},
                IsNativeHandoffRestored(f.handoff, f.id)) == NativeStopReturnDisposition::Unresolved);
        Check(state, "production shared readback commits the exact CR4 before the final CR3 transition",
            f.Restore() && f.handoff.applied_cr4 == expected && IsNativeHandoffRestored(f.handoff, f.id));
        Check(state, "both VMXE views require the same checked receipt for native classification",
            ClassifyNativeStopReturn({0, false, true, (expected & kCr4Vmxe) != 0, true},
                IsNativeHandoffRestored(f.handoff, f.id)) == NativeStopReturnDisposition::Native);
        Check(state, "only the matching returned attempt publishes quiescence once",
            ConfirmNativeHandoffReturn(f.handoff, f.id) && IsNativeHandoffReturned(f.handoff, f.id) &&
            !ConfirmNativeHandoffReturn(f.handoff, f.id));
        auto next = f.id;
        Check(state, "a completed handoff cannot begin another stop or be cancelled as a deferral",
            !BeginNativeHandoff(f.handoff, next) && !CancelNativeHandoff(f.handoff, f.id));
    }
}

void FailuresAndRetries(TestState& state) {
    Fixture resumed;
    const bool off = resumed.Seal() && HvTestNativeHandoffOff(&resumed.handoff, resumed.id.attempt, 0) == 1 && resumed.Restore();
    const u64 later_cr4 = resumed.handoff.target_cr4 ^ 0x80;
    Check(state, "legal CR4 changes after IRET do not invalidate an already applied native target",
        off && later_cr4 != resumed.handoff.applied_cr4 && ConfirmNativeHandoffReturn(resumed.handoff, resumed.id));
    Fixture preempted;
    ++preempted.id.sequence;
    Check(state, "the first checked Root path may bind a sequence advanced before VMCALL",
        preempted.Seal());
    for (u32 read = 1; read <= 4; ++read) {
        Fixture f; f.fail_read = read;
        Check(state, "each failed actual VMCS capture leaves no sealed or completed handoff",
            !f.Seal() && f.handoff.phase == NativeHandoffPhase::Failed && f.handoff.completed_attempt == 0 &&
            !IsNativeHandoffOff(f.handoff, f.id, f.raw));
    }
    for (const u64 flags : {u64{1}, u64{0x40}, u64{0x41}}) {
        Fixture f;
        Check(state, "CF or ZF failure cannot publish an Off receipt",
            f.Seal() && HvTestNativeHandoffOff(&f.handoff, f.id.attempt, flags) == 0 &&
            f.handoff.phase == NativeHandoffPhase::Sealed && f.handoff.completed_attempt == 0);
    }
    for (u32 field = 0; field < 6; ++field) {
        Fixture f; const bool sealed = f.Seal(); auto wrong = f.id;
        if (field == 0) ++wrong.attempt;
        else if (field == 1) wrong.owner += 8;
        else if (field == 2) wrong.frame += 64;
        else if (field == 3) wrong.vmcs01 += 4096;
        else if (field == 4) ++wrong.sequence;
        else ++wrong.cpu;
        Check(state, "a receipt cannot transfer between owner CPU frame VMCS sequence or attempt",
            sealed && HvTestNativeHandoffOff(&f.handoff, f.id.attempt, 0) == 1 &&
            !IsNativeHandoffOff(f.handoff, wrong, f.handoff.target_cr4) &&
            !ConfirmNativeHandoffReturn(f.handoff, wrong));
    }
    for (u32 field = 0; field < 6; ++field) {
        Fixture f; const bool sealed = f.Seal();
        if (field == 0) ++f.handoff.signature;
        else if (field == 1) ++f.handoff.attempt;
        else if (field == 2) f.handoff.phase = NativeHandoffPhase::Armed;
        else if (field == 3) f.handoff.completed_attempt = f.id.attempt;
        else if (field == 4) f.handoff.raw_cr4 ^= kCr4Vmxe;
        else f.handoff.target_cr4 ^= 0x80;
        const auto published = HvTestNativeHandoffOff(&f.handoff, f.id.attempt, 0);
        Check(state, "damaged or stale sealed evidence cannot produce a releasable receipt",
            sealed && (field >= 4 ? published == 1 : published == 2) &&
            !IsNativeHandoffOff(f.handoff, f.id, f.handoff.target_cr4));
    }
    Fixture f; const auto old = f.id;
    Check(state, "ordinary early deferral cancels an armed attempt without an Off receipt",
        CancelNativeHandoff(f.handoff, old) && f.handoff.attempt == old.attempt && f.handoff.completed_attempt == 0);
    Check(state, "a retry gets a new attempt and cannot inherit a deferred target",
        BeginNativeHandoff(f.handoff, f.id) && f.id.attempt == old.attempt + 1 &&
        f.handoff.target_cr4 == 0 && f.Seal() && HvTestNativeHandoffOff(&f.handoff, f.id.attempt, 0) == 1 &&
        !IsNativeHandoffOff(f.handoff, old, f.handoff.target_cr4));
    Check(state, "duplicate publication after physical Off uses the independent failure path",
        HvTestNativeHandoffOff(&f.handoff, f.id.attempt, 0) == 2 && f.handoff.phase == NativeHandoffPhase::Failed &&
        !IsNativeHandoffReturned(f.handoff, f.id));
    Fixture overflow;
    const bool cancelled = CancelNativeHandoff(overflow.handoff, overflow.id);
    overflow.handoff.attempt = ~u64{0};
    Check(state, "attempt exhaustion never wraps to a reusable receipt",
        cancelled && !BeginNativeHandoff(overflow.handoff, overflow.id) &&
        overflow.handoff.attempt == ~u64{0} && overflow.id.attempt == 0);
    for (const u64 mask : {u64{0}, kCr4Vmxe | 0x80}) {
        Fixture bad;
        Check(state, "unknown guest host mask cannot fabricate a CR4 restore target",
            BindNativeHandoffRoot(bad.handoff, bad.id) && !SealNativeHandoff(bad.handoff, bad.id, bad.raw, mask, 0, bad.raw) &&
            bad.handoff.phase == NativeHandoffPhase::Failed);
    }
    Fixture changed;
    Check(state, "capture rejects a changed physical CR4 rather than using an old snapshot",
        BindNativeHandoffRoot(changed.handoff, changed.id) &&
        !SealNativeHandoff(changed.handoff, changed.id, changed.raw ^ 0x80, kCr4Vmxe, 0, changed.raw));
    for (const u64 difference : {u64{0x80}, kCr4Vmxe}) {
        Fixture bad;
        Check(state, "an incomplete CR4 readback never reaches Restored or Returned",
            bad.Seal() && HvTestNativeHandoffOff(&bad.handoff, bad.id.attempt, 0) == 1 &&
            HvTestNativeHandoffCr4(&bad.handoff, bad.id.attempt, bad.handoff.target_cr4 ^ difference, bad.handoff.target_cr4) == 2 &&
            bad.handoff.phase == NativeHandoffPhase::Failed && !ConfirmNativeHandoffReturn(bad.handoff, bad.id));
    }
    Fixture duplicate;
    Check(state, "a second seal invalidates the old target instead of making it reusable",
        duplicate.Seal() && !duplicate.Seal() && duplicate.handoff.phase == NativeHandoffPhase::Failed);
}

void BoundLifecycle(TestState& state) {
    Fixture bound;
    auto wrong = bound.id;
    ++wrong.cpu;
    Check(state, "the first Root binding cannot transfer the guest stop attempt to another CPU",
        !BindNativeHandoffRoot(bound.handoff, wrong) && bound.handoff.phase == NativeHandoffPhase::Armed);
    Check(state, "Root binds the current sequence once without reusing an older bound sequence",
        BindNativeHandoffRoot(bound.handoff, bound.id) && !BindNativeHandoffRoot(bound.handoff, bound.id) &&
        bound.handoff.sequence == bound.id.sequence && bound.handoff.phase == NativeHandoffPhase::Bound);
    wrong = bound.id;
    ++wrong.sequence;
    Check(state, "a late deferral cannot cancel a different bound sequence",
        !CancelNativeHandoff(bound.handoff, wrong) && bound.handoff.phase == NativeHandoffPhase::Bound);
    const u64 old_attempt = bound.id.attempt;
    Check(state, "a matching late deferral cancels Bound and retains the monotonic attempt",
        CancelNativeHandoff(bound.handoff, bound.id) && bound.handoff.phase == NativeHandoffPhase::Idle &&
        bound.handoff.attempt == old_attempt && BeginNativeHandoff(bound.handoff, bound.id) &&
        bound.id.attempt == old_attempt + 1 && bound.id.sequence == 0 && bound.handoff.completed_attempt == 0);
    for (u32 stage = 0; stage < 3; ++stage) {
        Fixture committed;
        bool ready = committed.Seal();
        if (stage >= 1) ready = ready && HvTestNativeHandoffOff(&committed.handoff, committed.id.attempt, 0) == 1;
        if (stage >= 2) ready = ready && committed.Restore();
        const auto phase = committed.handoff.phase;
        Check(state, "Sealed Off and Restored can never be cancelled as ordinary guest deferral",
            ready && !CancelNativeHandoff(committed.handoff, committed.id) && committed.handoff.phase == phase);
    }
    Check(state, "a physical Off proof cannot be reclassified as an active deferred guest",
        ClassifyNativeStopReturn({1, true, false, false, true}, true) == NativeStopReturnDisposition::Unresolved);
}
}  // namespace

void RunNativeHandoffContract(const fs::path& root, TestState& state) {
    ViewsAndReceipts(state);
    FailuresAndRetries(state);
    BoundLifecycle(state);
    const auto entry = ReadText(root / "src/asm/vmx_entry.asm", state);
    const auto stop = ReadText(root / "src/vmx/vmx_stop.cpp", state);
    const auto stop_call = ReadText(root / "src/vmx/native_stop_call.cpp", state);
    const auto marker = ReadText(root / "src/vmx/native_teardown.cpp", state);
    const auto release = ReadText(root / "src/vmx/vmx_teardown_state.cpp", state);
    Check(state, "actual native restore seals and stages a checked virtual CR4 before VMCLEAR",
        ContainsInOrder(marker, {"BindNativeHandoffRoot", "CommitNativeTeardownMarker", "NativeTeardownDecision::Proceed", "CaptureNativeHandoff"}) &&
        ContainsInOrder(entry, {"NATIVE_LOAD_SEALED_HANDOFF r12, r13, r10", "mov [r9 + RST_CR4], rax", "call HvClearCurrentVmcsAndRecord",
            "vmxoff\n    NATIVE_RECORD_VMXOFF r12, r13", "mov rax, [r9 + RST_CR4]", "mov cr4, rax", "mov rdx, cr4",
            "NATIVE_RECORD_CR4_RESTORE r12, r13, rdx, rax", "btc rax, 7", "mov cr3, rax"}));
    Check(state, "actual stop binds a fresh attempt and requires a matching receipt before publishing quiescence",
        ContainsInOrder(stop, {"&vcpu->State, VcpuTearingDown", "BeginNativeHandoff", "&vcpu->TeardownRequest, 1",
            "InvokeNativeStopCall", "IsNativeHandoffRestored", "ClassifyNativeStopReturn", "CancelNativeHandoff",
            "ConfirmNativeHandoffReturn", "&vcpu->TeardownQuiesced, 1"}) && Contains(release, "IsNativeHandoffReturned"));
    Check(state, "the private stop masks IF before preflight and restores the caller state through SEH",
        ContainsInOrder(stop_call, {"__readeflags()", "__try", "_disable();", "HvCall(HYPERVISOR_MAGIC",
            "__finally", "if ((caller_flags & (1ULL << 9)) != 0) _enable();", "else _disable();"}));
    const auto fail_begin = entry.find("teardownReceiptFailed:");
    const auto fail_end = entry.find("teardownVmxoffFailed:", fail_begin);
    const auto failed = fail_begin != std::string::npos && fail_end > fail_begin
        ? entry.substr(fail_begin, fail_end - fail_begin) : std::string{};
    Check(state, "post VMXOFF receipt rejection never retries VMX or calls the pre Off fatal path",
        Contains(failed, "NATIVE_FAIL_HANDOFF") && Contains(failed, "hlt") &&
        !Contains(failed, "call ") && !Contains(failed, "vmxoff") && !Contains(failed, "vmclear"));
}
}  // namespace knhv_tests
