#include "test_support.h"
#include "nested_test_fixture.h"
#include "native_msr_transfer_fixture.h"
#include "knhv_native_msr_entry_binding.h"
#include "../src/nested/nested_internal.h"
#include <map>

namespace knhv_tests {
namespace {
using namespace knhv;

struct Fixture {
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    msr_transfer::Fixture data;
    NativeVmxMsrBank bank = BuildTestNativeVmxMsrBank();
    NativeHost12Snapshot host{};
    std::array<NativeMsrListEntry, 4> entries{};
    NativeEntryMsrShadowState shadow{};
    NativeEntryMsrBinding binding{};
    NativeEntryMsrBindInput input{};
    bool ready = false;

    explicit Fixture(bool invalid_header = false) {
        ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 7, 3);
        ready &= model.WriteField(kVmcsFieldVmentryMsrLoadAddress, 0x1000).status == HvStatus::Success &&
            model.WriteField(kVmcsFieldVmentryMsrLoadCount, 1).status == HvStatus::Success;
        host.ready = true;
        host.generation = bank.capabilities.generation;
        host.logical_index = bank.capabilities.logical_index;
        host.capabilities.linear_bits = 48;
        host.capabilities.efer_allowed = 0xD01;
        data.Table(NativeMsrListKind::EntryLoad, 0x1000, 1);
        data.Entry(0x1000, 0x174, 0xABCD0010, invalid_header ? 1U : 0U);
        NativeEntryMsrShadowInput copy{};
        copy.lists = &data.plan;
        copy.memory = data.input.memory;
        copy.source = {host.generation, owner.epoch, owner.sequence, model.cpu.current_vmcs_gpa,
            owner.logical_index, model.cpu.generation};
        copy.policy = {&host, &bank, 0, false, true};
        copy.destination = entries.data();
        copy.physical = 0xD000;
        copy.capacity = 4;
        copy.physical_bits = 48;
        copy.vmx_basic = bank.capabilities.vmx_basic;
        copy.vmx_misc_known = true;
        copy.identity = [](void*) { return true; };
        ready &= PrepareNativeEntryMsrShadow(copy, shadow);
        nested_internal::NativeOperandContext operands{};
        operands.validate_entry = [](void*, const NestedVcpu&, const NestedVmcs12&) { return nested_internal::NativeEntryDecision::Ready; };
        operands.read_entry_interruptibility = [](void*, u64& value) { value = 0; return true; };
        const auto launch = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
        ready &= nested_internal::DispatchNestedPreparedWithOperands(owner, &launch, ticket, &operands).action == NestedAction::EnterL2;
        input = {&owner, &ticket, &shadow, entries.data(), 4, host.generation, 0x2000, 0x3000};
    }
    bool Seal() { return ready && SealNativeEntryMsrBinding(input, binding); }
};

struct Ops {
    Fixture& f;
    u64 current = 0x3000;
    u64 address = 0xD000, count = 1;
    u32 reads = 0, writes = 0, count_reads = 0;
    u32 fail_current = 0, fail_field = ~u32{0};
    bool owned = true, fail_write = false, fail_readback = false, corrupt_readback = false, lose_after_write = false;
    bool lose_final = false;

    bool Identity() const { return owned && ValidateNativeEntryMsrBinding(f.input, f.binding); }
    bool ReadCurrent(u64& value) {
        value = current;
        ++reads;
        if (lose_final && reads == 2) owned = false;
        return reads != fail_current;
    }
    bool ReadField(u32 field, u64& value) {
        if (field == fail_field) return false;
        if (field == kVmcsFieldVmentryMsrLoadAddress) { value = address; return true; }
        if (field != kVmcsFieldVmentryMsrLoadCount) return false;
        ++count_reads;
        if (fail_readback && writes != 0) return false;
        value = count | (corrupt_readback && writes != 0 ? 1U : 0U);
        return true;
    }
    bool WriteField(u32 field, u64 value) {
        ++writes;
        if (fail_write || field != kVmcsFieldVmentryMsrLoadCount) return false;
        count = value;
        if (lose_after_write) owned = false;
        return true;
    }
};

void CheckSeal(TestState& state) {
    Fixture f;
    NativeMsrEntryArea area{};
    Check(state, "a complete candidate shadow describes an owned hardware area while retaining its original guest address",
        f.ready && DescribeNativeEntryMsrShadow(f.shadow, f.entries.data(), 4, area) && area.ready &&
            area.physical == 0xD000 && area.source.address == 0x1000 && area.source.count == 1);
    Check(state, "prepared ticket binding explicitly advances the candidate sequence without relabelling its source",
        f.Seal() && f.binding.phase == NativeMsrBindingPhase::Sealed &&
            f.binding.sequence == f.shadow.source.sequence + 1 && f.binding.shadow.source.sequence == f.shadow.source.sequence);
    f.entries[0].value ^= 1;
    Check(state, "changed shadow contents cannot retain a valid binding or publish an owned plan area",
        !ValidateNativeEntryMsrBinding(f.input, f.binding) && !DescribeNativeEntryMsrShadow(f.shadow, f.entries.data(), 4, area));
    bool rejected = true;
    for (u32 change = 0; change < 8; ++change) {
        Fixture wrong;
        switch (change) {
            case 0: ++wrong.shadow.source.sequence; break;
            case 1: wrong.shadow.source.sequence = ~u64{0}; break;
            case 2: ++wrong.shadow.source.cpu; break;
            case 3: ++wrong.shadow.source.capability_generation; break;
            case 4: ++wrong.shadow.source.epoch; break;
            case 5: ++wrong.shadow.source.model_generation; break;
            case 6: wrong.shadow.source.region_gpa += 0x1000; break;
            default: wrong.shadow.range.address += 16; break;
        }
        rejected &= wrong.ready && !SealNativeEntryMsrBinding(wrong.input, wrong.binding);
    }
    Check(state, "entry binding refuses wrong sequence overflow CPU capability epoch model and frozen descriptor", rejected);
}

void CheckConsume(TestState& state) {
    Fixture f;
    Ops ops{f};
    const bool armed = f.Seal() && ArmNativeEntryMsrBinding(ops, f.binding);
    const bool first = armed && ObserveNativeEntryMsrBinding(ops, false, f.binding);
    u64 original = 0;
    const bool second = first && ObserveNativeEntryMsrBinding(ops, false, f.binding);
    Check(state, "first normal02 exit clears and reads back physical entry count exactly once without changing VMCS12",
        second && ops.count == 0 && ops.writes == 1 && f.binding.phase == NativeMsrBindingPhase::Consumed &&
            f.binding.clear_confirmed && ReadNestedVmcsField(&f.model.cpu, kVmcsFieldVmentryMsrLoadCount, &original) && original == 1);
    Check(state, "a cancelled cleared02 binding is retired and cannot arm another physical entry",
        second && RetireNativeEntryMsrBinding(f.binding, 0x2000, true) &&
            f.binding.phase == NativeMsrBindingPhase::Retired && !ArmNativeEntryMsrBinding(ops, f.binding));
    Fixture failed;
    Ops failure{failed};
    Check(state, "bit31 entry failure retains the original physical list and never claims normal consumption",
        failed.Seal() && ArmNativeEntryMsrBinding(failure, failed.binding) &&
            ObserveNativeEntryMsrBinding(failure, true, failed.binding) && failure.count == 1 && failure.writes == 0 &&
            failed.binding.phase == NativeMsrBindingPhase::EntryFailed && !failed.binding.clear_confirmed);
    Fixture mismatch;
    Ops bad{mismatch};
    bad.address = 0x1000;
    Check(state, "a physical guest GPA in place of the owned table cannot arm the entry binding",
        mismatch.Seal() && !ArmNativeEntryMsrBinding(bad, mismatch.binding) && bad.writes == 0);
}

void CheckFailures(TestState& state) {
    bool denied = true;
    for (u32 fault = 0; fault < 8; ++fault) {
        Fixture f;
        Ops ops{f};
        const bool armed = f.Seal() && ArmNativeEntryMsrBinding(ops, f.binding);
        ops.reads = 0;
        if (fault == 0) ops.owned = false;
        if (fault == 1) ops.fail_current = 1;
        if (fault == 2) ops.fail_field = kVmcsFieldVmentryMsrLoadAddress;
        if (fault == 3) ops.fail_field = kVmcsFieldVmentryMsrLoadCount;
        if (fault == 4) ops.fail_write = true;
        if (fault == 5) ops.fail_readback = true;
        if (fault == 6) ops.corrupt_readback = true;
        if (fault == 7) ops.lose_after_write = true;
        denied &= armed && !ObserveNativeEntryMsrBinding(ops, false, f.binding) &&
            f.binding.phase == NativeMsrBindingPhase::Failed && f.binding.failed;
    }
    Check(state, "all entry count consumption failures keep the CPU unauthorized for continuation", denied);
    Fixture lost;
    Ops ops{lost};
    const bool armed = lost.Seal() && ArmNativeEntryMsrBinding(ops, lost.binding);
    ops.lose_after_write = true;
    Check(state, "identity loss after clearing entry count preserves the real write instead of restoring a replayable count",
        armed && !ObserveNativeEntryMsrBinding(ops, false, lost.binding) && ops.count == 0 &&
            lost.binding.clear_attempted && lost.binding.failed);
}

void CheckBoundaries(TestState& state) {
    Fixture dirty;
    dirty.binding.clear_confirmed = true;
    Check(state, "an idle binding with old clear evidence cannot certify a new entry table",
        dirty.ready && !SealNativeEntryMsrBinding(dirty.input, dirty.binding));
    NativeEntryMsrBinding unbound{};
    unbound.phase = NativeMsrBindingPhase::Failed;
    Check(state, "an unbound failed record cannot retire using a null current VMCS as ownership proof",
        !RetireNativeEntryMsrBinding(unbound, 0, true));
    bool release = true;
    for (const auto phase : {NativeMsrBindingPhase::Idle, NativeMsrBindingPhase::Sealed, NativeMsrBindingPhase::Armed,
         NativeMsrBindingPhase::Consumed, NativeMsrBindingPhase::EntryFailed, NativeMsrBindingPhase::Failed,
         NativeMsrBindingPhase::Retired}) {
        NativeEntryMsrBinding record{};
        record.phase = phase;
        const bool expected = phase == NativeMsrBindingPhase::Idle || phase == NativeMsrBindingPhase::Retired;
        release &= CanReleaseNativeEntryMsrBinding(record) == expected;
    }
    Check(state, "owned entry table backing is releasable only before binding or after proven retirement", release);
    Fixture impossible(true);
    Ops normal{impossible};
    Check(state, "a normal exit cannot consume a table containing a guaranteed failing entry",
        impossible.Seal() && ArmNativeEntryMsrBinding(normal, impossible.binding) &&
            !ObserveNativeEntryMsrBinding(normal, false, impossible.binding) && normal.writes == 0 &&
            impossible.binding.phase == NativeMsrBindingPhase::Failed);
    Fixture consumed;
    Ops resume{consumed};
    const bool done = consumed.Seal() && ArmNativeEntryMsrBinding(resume, consumed.binding) &&
        ObserveNativeEntryMsrBinding(resume, false, consumed.binding);
    consumed.entries[0].value ^= 1;
    const bool stable = done && ValidateNativeEntryMsrBinding(consumed.input, consumed.binding) &&
        ObserveNativeEntryMsrBinding(resume, false, consumed.binding);
    resume.count = 1;
    Check(state, "consumed tables do not rehash unused payload but a restored nonzero physical count is isolated",
        stable && resume.writes == 1 && !ObserveNativeEntryMsrBinding(resume, false, consumed.binding) &&
            consumed.binding.phase == NativeMsrBindingPhase::Failed && resume.writes == 1);
    Fixture later_failure;
    Ops late{later_failure};
    Check(state, "a bit31 event after normal consumption cannot restart or consume the old entry table",
        later_failure.Seal() && ArmNativeEntryMsrBinding(late, later_failure.binding) &&
            ObserveNativeEntryMsrBinding(late, false, later_failure.binding) &&
            !ObserveNativeEntryMsrBinding(late, true, later_failure.binding) && late.writes == 1);
    bool evidence = true;
    for (const bool identity : {false, true}) {
        Fixture final;
        Ops ops{final};
        const bool armed = final.Seal() && ArmNativeEntryMsrBinding(ops, final.binding);
        ops.reads = 0;
        if (identity) ops.lose_final = true;
        else ops.fail_current = 2;
        evidence &= armed && !ObserveNativeEntryMsrBinding(ops, false, final.binding) &&
            final.binding.phase == NativeMsrBindingPhase::Failed && final.binding.clear_attempted &&
            final.binding.clear_written && final.binding.clear_confirmed && ops.count == 0;
    }
    Check(state, "final current or identity failure after readback preserves all clear evidence and never authorizes resume", evidence);
    Fixture retire;
    Ops retirement{retire};
    Check(state, "retirement requires both the original current VMCS and released02 proof without changing a live phase",
        retire.Seal() && ArmNativeEntryMsrBinding(retirement, retire.binding) &&
            !RetireNativeEntryMsrBinding(retire.binding, 0x9000, true) &&
            !RetireNativeEntryMsrBinding(retire.binding, 0x2000, false) && retire.binding.phase == NativeMsrBindingPhase::Armed);
}

}  // namespace

void RunNativeMsrEntryBindingContract(const fs::path& root, TestState& state) {
    CheckSeal(state); CheckConsume(state); CheckFailures(state); CheckBoundaries(state);
    const auto entry = ReadText(root / "src/vmx/native_nested_entry.cpp", state);
    Check(state, "actual candidate preparation rebuilds full controls and host state after obtaining the owned entry table",
        ContainsInOrder(entry, {"PrepareNativeEntryMsrShadowCandidate(vcpu, candidate)", "DescribeNativeEntryMsrs01",
            "BuildNativeVmcs02Plan(entry.source01, input, entry.plan02)", "ValidateHostProfile(entry, input)"}));
    const auto exit = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    Check(state, "actual entry count consumption precedes live MSR capture and any normal exit dispatch",
        ContainsInOrder(exit, {"CaptureNativeVmexit(source, entry.exit_capture)", "ObserveNativeEntryMsrs02(vcpu)",
            "CaptureNativeMsrLive02(vcpu, context, true)"}));
    const auto actual = ReadText(root / "src/vmx/native_msr_entry_binding.cpp", state);
    Check(state, "actual Stage and exit binding use their distinct Root01 and Pending02 control scopes",
        ContainsInOrder(actual, {"if (staging)", "NativeVmEntryPhase::Root01", "control->sequence < entry.ticket.sequence",
            "entry.exit_capture.Succeeded()", "NativeVmEntryPhase::Pending02", "control->sequence == entry.ticket.sequence"}));
    Check(state, "actual entry binding wraps checked physical reads writes and synchronizes the consumed runtime count",
        ContainsInOrder(actual, {"MemoryBarrier()", "HvVmPtrSt", "HvVmReadChecked", "HvVmWrite"}) &&
            ContainsInOrder(actual, {"bool ObserveNativeEntryMsrs02", "ObserveNativeEntryMsrBinding",
                "entry.runtime02.Put(knhv::kVmcsFieldVmentryMsrLoadCount, 0)"}));
    Check(state, "actual Stage arms only after programming and cancels binding only after clear02 recovery",
        ContainsInOrder(entry, {"entry.programming = knhv::ProgramNativeVmcs02", "entry.programming.Succeeded()",
            "ArmPreparedNativeEntryMsrs02"}) && ContainsInOrder(entry, {"bool RestoreNativeNestedVmcs01",
                "RecoverOriginalVmcs", "ownership.original_current", "RetireNativeEntryMsrBinding"}));
}

}  // namespace knhv_tests
