#include "test_support.h"
#include "knhv_native_retirement.h"
#include "knhv_native_nmi_delivery.h"
#include <array>
#include <map>

namespace knhv_tests {
namespace {
using namespace knhv;

struct Ops {
    std::map<u32, u64> fields{{kVmcsFieldGuestInterruptibilityInfo, 1},
        {kVmcsFieldGuestPendingDebugExceptions, 1}, {kVmcsFieldGuestEfer, 0x500},
        {kVmcsFieldGuestCsArBytes, 0xA09B}, {kVmcsFieldGuestCr4, 0x620}};
    u64 current = 0x1000;
    u32 currents = 0, reads = 0, writes = 0, contexts = 0;
    u32 fail_current = 0, fail_read = 0, fail_write = 0;
    bool wrong_final = false, mismatch = false, alias_rsp = false;
    u32 final_current = 3;
    bool bank_available = false, require_bank = false;
    NativeVmxCompletionPlan context{};

    bool ReadCurrent(u64& value) {
        ++currents;
        value = wrong_final && currents == final_current ? 0x2000 : current;
        return currents != fail_current && (!require_bank || bank_available);
    }
    bool ReadField(u32 field, u64& value) {
        if (++reads == fail_read || fields.find(field) == fields.end()) return false;
        value = fields[field] ^ (mismatch && writes != 0 ? 1U : 0U);
        return true;
    }
    bool WriteField(u32 field, u64 value) {
        if (++writes == fail_write) return false;
        fields[field] = value;
        if (alias_rsp && field == kVmcsFieldGuestRip) fields[kVmcsFieldGuestRsp] ^= 8;
        return true;
    }
    bool CommitContext(const NativeVmxCompletionPlan& plan) { ++contexts; context = plan; return true; }
};

NativeVmxCompletionInput Input() {
    NativeVmxCompletionInput value{};
    value.rip = 0xFFFF800000001000ULL;
    value.rsp = 0xFFFF800000008000ULL;
    value.rflags = 0x8D7;
    value.instruction_length = 3;
    value.efer = 0x500;
    value.update_vmx_status = false;
    return value;
}

NativeRetirementSnapshot Snapshot(Ops& ops, const NativeVmxCompletionInput& input) {
    const u64 rsp = ops.fields.count(kVmcsFieldGuestRsp) != 0 ? ops.fields[kVmcsFieldGuestRsp] : Input().rsp;
    const u64 flags = ops.fields.count(kVmcsFieldGuestRflags) != 0 ? ops.fields[kVmcsFieldGuestRflags] : input.rflags;
    ops.fields[kVmcsFieldGuestRip] = input.rip;
    ops.fields[kVmcsFieldGuestRsp] = rsp;
    ops.fields[kVmcsFieldGuestRflags] = flags;
    return {{0x8000, 0x1000, 0x4000, 0, 3, 10, 42},
        {input.rip, rsp, flags, ops.fields[kVmcsFieldGuestInterruptibilityInfo],
            ops.fields[kVmcsFieldGuestPendingDebugExceptions], true}, ops.fields[kVmcsFieldGuestCsArBytes], true};
}

void CheckRoutes(TestState& test) {
    for (const u32 reason : {10U, 18U, 28U, 31U, 32U, 55U}) {
        Check(test, "successful ordinary01 instructions select complete retirement",
            SelectNativeRetirement({true, false, false, false, reason}) == NativeRetirementAction::Vmcs01);
    }
    for (const auto request : {NativeRetirementRequest{false},
        NativeRetirementRequest{true, true}, NativeRetirementRequest{true, false, true},
        NativeRetirementRequest{false, true, false, false, 20, NativeVmEntryPhase::Pending02}}) {
        Check(test, "faults fatal paths dedicated completion and EnterL2 do not retire again",
            SelectNativeRetirement(request) == NativeRetirementAction::Skip);
    }
    Check(test, "authorized unload preserves its separate single advance path",
        SelectNativeRetirement({true, false, false, true, 18}) == NativeRetirementAction::NativeUnload);
    Check(test, "an ordinary abort or advancing02 cannot select native unload or ordinary01 completion",
        SelectNativeRetirement({true, false, false, true, 10}) == NativeRetirementAction::Invalid &&
        SelectNativeRetirement({true, false, false, false, 10, NativeVmEntryPhase::Pending02}) == NativeRetirementAction::Invalid);
    Check(test, "asynchronous NMI window and timer exits cannot be retired as instructions",
        SelectNativeRetirement({true, false, false, false, 8}) == NativeRetirementAction::Invalid &&
        SelectNativeRetirement({true, false, false, false, 52}) == NativeRetirementAction::Invalid);
}

void CheckCompletion(TestState& test) {
    for (const u64 blocking : {0ULL, 1ULL, 2ULL, 8ULL, 9ULL, 10ULL}) {
        for (const bool tf : {false, true}) {
            for (const bool btf : {false, true}) {
                Ops ops;
                auto value = Input();
                value.rflags |= tf ? 1U << 8 : 0;
                value.debugctl = btf ? 2 : 0;
                value.rsp = 0xAABBCCDDEEFF0011ULL;
                ops.fields[kVmcsFieldGuestInterruptibilityInfo] = blocking;
                const auto snapshot = Snapshot(ops, value);
                Check(test, "ordinary retirement clears only instruction shadow and preserves final CR RSP and status effects",
                    CommitNativeOrdinaryRetirement(ops, 0x1000, value, snapshot) && !ops.bank_available &&
                    ops.context.rip == value.rip + 3 && ops.context.rsp == value.rsp && ops.context.rflags == value.rflags &&
                    ops.context.blocking == (blocking & ~3ULL) &&
                    ops.context.pending_debug == (1U | (tf && !btf ? 0x4000U : 0)) &&
                    ops.fields[kVmcsFieldGuestCr4] == 0x620 && ops.contexts == 1);
            }
        }
    }
    Ops compatibility;
    auto value = Input();
    value.rip = 0xFFFFFFFE;
    compatibility.fields[kVmcsFieldGuestCsArBytes] = 0xC09B;
    const auto snapshot = Snapshot(compatibility, value);
    Check(test, "ordinary compatibility mode completion wraps EIP instead of stopping L0",
        CommitNativeOrdinaryRetirement(compatibility, 0x1000, value, snapshot) && compatibility.context.rip == 1);
    Ops unavailable;
    unavailable.require_bank = true;
    Check(test, "a guarded bank operation still rejects missing bank data without partial retirement",
        !CaptureAndCommitNativeCompletion(unavailable, 0x1000, Input()) && unavailable.writes == 0 && unavailable.contexts == 0);
}

void CheckCachedCommit(TestState& test) {
    Ops fast;
    fast.fields[kVmcsFieldGuestInterruptibilityInfo] = 0;
    auto snapshot = Snapshot(fast, Input());
    Check(test, "ordinary CPUID writes only RIP while retaining all five readbacks and current checks",
        CommitNativeOrdinaryRetirement(fast, 0x1000, Input(), snapshot) &&
        fast.writes == 1 && fast.reads == 5 && fast.currents == 2 && fast.contexts == 1);
    const auto identity = snapshot.identity;
    Check(test, "cached retirement binds the synchronous exit owner and frame", MatchNativeRetirementSnapshot(snapshot, identity));
    for (u32 field = 0; field < 7; ++field) {
        auto wrong = identity;
        if (field == 0) wrong.owner += 8;
        if (field == 1) wrong.vmcs01 += 0x1000;
        if (field == 2) wrong.frame += 64;
        if (field == 3) ++wrong.sequence;
        if (field == 4) ++wrong.cpu;
        if (field == 5) ++wrong.reason;
        if (field == 6) ++wrong.exit_count;
        Check(test, "cached retirement rejects cross-exit owner CPU frame or control rebinding",
            !MatchNativeRetirementSnapshot(snapshot, wrong));
    }
    Ops alias;
    alias.fields[kVmcsFieldGuestInterruptibilityInfo] = 0;
    alias.alias_rsp = true;
    const auto before = Snapshot(alias, Input());
    Check(test, "readback still detects corruption of an unchanged field when its write is skipped",
        !CommitNativeOrdinaryRetirement(alias, 0x1000, Input(), before) && alias.contexts == 0);
    for (u32 step = 0; step < 14; ++step) {
        Ops failed;
        failed.final_current = 2;
        auto input = Input();
        input.rflags |= 1U << 8;
        input.rsp += 64;
        failed.fields[kVmcsFieldGuestRflags] = 0x202;
        const auto source = Snapshot(failed, input);
        if (step < 2) failed.fail_current = step + 1;
        else if (step < 7) failed.fail_read = step - 1;
        else if (step < 12) failed.fail_write = step - 6;
        else if (step == 12) failed.wrong_final = true;
        else failed.mismatch = true;
        Check(test, "dirty-field retirement failures preserve effects without publishing context",
            !CommitNativeOrdinaryRetirement(failed, 0x1000, input, source) && failed.contexts == 0 &&
            failed.fields[kVmcsFieldGuestCr4] == 0x620);
    }
}

void CheckFailures(TestState& test) {
    for (u32 step = 0; step < 19; ++step) {
        Ops ops;
        if (step < 3) ops.fail_current = step + 1;
        else if (step < 12) ops.fail_read = step - 2;
        else if (step < 17) ops.fail_write = step - 11;
        else if (step == 17) ops.wrong_final = true;
        else ops.mismatch = true;
        Check(test, "failed collection write readback or final ownership cannot publish a retired context",
            !CaptureAndCommitNativeCompletion(ops, 0x1000, Input()) && ops.contexts == 0 &&
            ops.fields[kVmcsFieldGuestCr4] == 0x620);
    }
}

void CheckNmiAfterRetirement(TestState& test) {
    struct NmiOps {
        Ops& source;
        u64 pending = 1;
        bool Identity() const { return true; }
        u64 Pending() const { return pending; }
        u64 Claim() { const u64 value = pending; pending = 0; return value; }
        bool Read(u32 field, u64& value) { return source.ReadField(field, value); }
        bool Write(u32 field, u64 value) { return source.WriteField(field, value); }
    };
    for (const bool tf : {false, true}) {
        Ops ops;
        auto input = Input();
        if (tf) input.rflags |= 1U << 8;
        ops.fields[kVmcsFieldPinControls] = 0x16;
        ops.fields[kVmcsFieldVmentryIntrInfo] = 0;
        ops.fields[kVmcsFieldGuestActivityState] = 0;
        const auto snapshot = Snapshot(ops, input);
        const bool retired = CommitNativeOrdinaryRetirement(ops, 0x1000, input, snapshot);
        alignas(4096) std::array<u8, kNativeHostIdtBytes> idt{};
        auto* delivery = new (idt.data() + kNativeNmiDeliveryOffset) NativeNmiDelivery{};
        const NativeNmiBinding binding{0x8000, reinterpret_cast<u64>(idt.data()), 0x1000, 0x4000, 3, 0};
        const bool ready = InitializeNativeNmiDelivery(*delivery, binding);
        NmiOps nmi{ops};
        Check(test, "retired shadow permits pending NMI while a queued single-step trap keeps priority",
            retired && ready && PrepareNativeNmiDelivery(nmi, *delivery, binding) ==
                (tf ? NativeNmiDeliveryResult::Waiting : NativeNmiDeliveryResult::Armed) && nmi.pending == (tf ? 1U : 0U));
    }
}
}  // namespace

void RunNativeRetirementContract(const fs::path& root, TestState& test) {
    CheckRoutes(test);
    CheckCompletion(test);
    CheckFailures(test);
    CheckCachedCommit(test);
    CheckNmiAfterRetirement(test);
    const auto dispatch = ReadText(root / "src/vmx/vmx_exit.cpp", test);
    const auto backend = ReadText(root / "src/vmx/native_vmx_completion.cpp", test);
    Check(test, "ordinary01 dispatch uses complete retirement and leaves authorized native unload separate",
        Contains(dispatch, "SelectNativeRetirement") && Contains(dispatch, "CompleteNativeOrdinaryInstruction") &&
        Contains(dispatch, "NativeRetirementAction::NativeUnload"));
    Check(test, "ordinary completion has no VMX bank requirement and uses the shared capture transaction",
        ContainsInOrder(backend, {"bool CompleteNativeOrdinaryInstruction", "CompletionOps ops{vcpu, context, false, &snapshot}",
            "CommitNativeOrdinaryRetirement"}) && Contains(backend, "CaptureAndCommitNativeCompletion"));
}
}  // namespace knhv_tests
