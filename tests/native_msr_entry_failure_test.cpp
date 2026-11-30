#include "test_support.h"
#include "nested_test_fixture.h"
#include "native_msr_transfer_fixture.h"
#include "knhv_native_msr_entry_failure.h"
#include "knhv_native_reflection.h"
#include "../src/nested/nested_internal.h"

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kPat = 0x0007040600070406ULL;
constexpr u64 kOtherPat = 0x0606060606060606ULL;
constexpr NativeMsrListEntry kFail{0xC0000100U, 0, 0};

struct Fixture {
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    msr_transfer::Fixture data;
    NativeVmxMsrBank bank = BuildTestNativeVmxMsrBank();
    NativeHost12Snapshot host{};
    std::array<NativeMsrListEntry, 8> entries{};
    NativeEntryMsrShadowState shadow{};
    NativeEntryMsrBinding binding{};
    NativeVmcs02Plan plan{};
    NativeVmexitCapture exit{};
    NativeMsrExitAssembly assembly{};
    NativeEntryMsrFailure proof{};
    NativeEntryMsrFailureInput input{};
    bool ready = false;

    Fixture(std::initializer_list<NativeMsrListEntry> table = {{0x277, 0, kOtherPat}, {0xC0000080U, 0, 0x101}, kFail},
            u64 qualification = 3, bool user_cet = false) {
        const u32 count = static_cast<u32>(table.size());
        ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 7, 3);
        ready &= model.WriteField(kVmcsFieldVmentryMsrLoadAddress, 0x1000).status == HvStatus::Success &&
            model.WriteField(kVmcsFieldVmentryMsrLoadCount, count).status == HvStatus::Success;
        host.ready = true;
        host.generation = bank.capabilities.generation;
        host.logical_index = bank.capabilities.logical_index;
        host.capabilities.linear_bits = 48;
        host.capabilities.efer_allowed = 0xD01;
        host.capabilities.cet_ss = host.capabilities.cet_ibt = user_cet;
        data.Table(NativeMsrListKind::EntryLoad, 0x1000, count);
        u64 address = 0x1000;
        for (const auto& item : table) {
            data.Entry(address, item.index, item.value, item.reserved);
            address += 16;
        }
        NativeEntryMsrShadowInput copy{};
        copy.lists = &data.plan;
        copy.memory = data.input.memory;
        copy.source = {host.generation, owner.epoch, owner.sequence, model.cpu.current_vmcs_gpa,
            owner.logical_index, model.cpu.generation};
        copy.policy = {&host, &bank, 0, false, true};
        copy.policy.cet_user_frame_known = user_cet;
        copy.destination = entries.data();
        copy.physical = 0xD000;
        copy.capacity = 8;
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
        input.source = {&owner, &ticket, &shadow, entries.data(), 8, host.generation, 0x2000, 0x3000};
        ready &= SealNativeEntryMsrBinding(input.source, binding);
        struct Ops {
            Fixture& f;
            bool Identity() { return ValidateNativeEntryMsrBinding(f.input.source, f.binding); }
            bool ReadCurrent(u64& value) { value = 0x3000; return true; }
            bool ReadField(u32 field, u64& value) {
                value = field == kVmcsFieldVmentryMsrLoadAddress ? 0xD000 : f.shadow.range.count;
                return field == kVmcsFieldVmentryMsrLoadAddress || field == kVmcsFieldVmentryMsrLoadCount;
            }
            bool WriteField(u32, u64) { return false; }
        } ops{*this};
        ready &= ArmNativeEntryMsrBinding(ops, binding) && ObserveNativeEntryMsrBinding(ops, true, binding);
        plan.msr_lists = data.plan;
        plan.image.Put(kVmcsFieldVmentryMsrLoadAddress, 0xD000);
        plan.image.Put(kVmcsFieldVmentryMsrLoadCount, count);
        plan.image.Put(kVmcsFieldEntryControls, (1U << 9) | (1U << 14) | (1U << 15));
        plan.image.Put(kVmcsFieldPrimaryControls, 0);
        plan.image.Put(kVmcsFieldGuestCr0, 0x80000021);
        plan.image.Put(kVmcsFieldGuestCr4, 0x2020);
        plan.image.Put(kVmcsFieldGuestPat, kPat);
        plan.image.Put(kVmcsFieldGuestEfer, 0xD01);
        exit.status = NativeVmexitStatus::Success;
        exit.raw_reason = 0x80000022U;
        exit.entry_failure = true;
        exit.metadata.Put(kVmcsFieldExitReason, exit.raw_reason);
        exit.metadata.Put(kVmcsFieldExitQualification, qualification);
        input.expected = {host.generation, owner.epoch, ticket.sequence, 11, 0x3000,
            owner.logical_index, owner.generation, NativeMsrLiveOrigin::Normal02};
        assembly.capture = input.expected;
        assembly.ready = true;
        assembly.entry_failure = true;
        assembly.kernel_gs_known = true;
        input.binding = &binding;
        input.exit = &exit;
        input.plan = &plan;
        input.assembly = &assembly;
        input.policy = copy.policy;
    }
    bool Build() { return ready && BuildNativeEntryMsrFailure(input, proof); }
    bool Match() const { return MatchNativeEntryMsrFailure({&proof, input.expected}, exit, plan); }
    u64 Value(u32 field) const { u64 value = 0; proof.guest_msrs.Get(field, value); return value; }
    void Mode(u32 entry_mode, u64 cr0, u64 cr4, u64 efer, u32 secondary = 0) {
        plan.image.Put(kVmcsFieldEntryControls, entry_mode | (1U << 14) | (1U << 15));
        plan.image.Put(kVmcsFieldGuestCr0, cr0);
        plan.image.Put(kVmcsFieldGuestCr4, cr4);
        plan.image.Put(kVmcsFieldGuestEfer, efer);
        plan.image.Put(kVmcsFieldPrimaryControls, secondary == 0 ? 0 : 1U << 31);
        if (secondary != 0) plan.image.Put(kVmcsFieldSecondaryControls, secondary);
    }
};

void CheckPrefix(TestState& state) {
    Fixture f;
    Check(state, "reason34 derives inherited PAT and normalized EFER from the completed ordered prefix",
        f.Build() && f.Match() && f.proof.completed_entries == 2 && f.Value(kVmcsFieldGuestPat) == kOtherPat &&
            f.Value(kVmcsFieldGuestEfer) == 0x501 && f.exit.guest.count == 0 && f.data.writes.empty());
    Fixture first({kFail}, 1);
    Check(state, "failure of the first MSR retains the successfully loaded initial02 guest MSRs",
        first.Build() && first.proof.completed_entries == 0 && first.Value(kVmcsFieldGuestPat) == kPat);
    Fixture duplicates({{0x277, 0, kOtherPat}, {0x277, 0, 0}, kFail}, 3);
    Check(state, "duplicate successful prefix writes retain hardware order",
        duplicates.Build() && duplicates.Value(kVmcsFieldGuestPat) == 0);
    Fixture dynamic({{0x277, 0, kOtherPat}, {0xC0000080U, 0, 0x801}}, 2);
    Check(state, "a paging-enabled LME change is attributed at the failing item without overwriting prior EFER",
        dynamic.Build() && dynamic.Value(kVmcsFieldGuestEfer) == 0xD01 && dynamic.Value(kVmcsFieldGuestPat) == kOtherPat);
    Fixture invalid({{0x277, 0, kOtherPat}, {0x277, 0, 2}}, 2);
    Check(state, "an invalid PAT failure preserves its successful predecessor",
        invalid.Build() && invalid.Value(kVmcsFieldGuestPat) == kOtherPat);
    Fixture suffix({kFail, {0x123456, 0, 0}}, 1);
    Check(state, "an unreachable unknown suffix cannot contaminate a proven first-item failure", suffix.Build());
    Fixture cet({kFail}, 1);
    cet.plan.image.Put(kVmcsFieldEntryControls, (1U << 9) | (1U << 14) | (1U << 15) | (1U << 20));
    cet.plan.image.Put(kVmcsFieldGuestSCet, 0x1008);
    cet.plan.image.Put(kVmcsFieldGuestSsp, 0xFFFF800000001000ULL);
    cet.plan.image.Put(kVmcsFieldGuestInterruptSspTable, 0xFFFF800000002000ULL);
    Check(state, "reason34 inherits completed implicit guest CET loads while preserving MSR prefix order",
        cet.Build() && cet.Value(kVmcsFieldGuestSCet) == 0x1008 && cet.Value(kVmcsFieldGuestSsp) == 0xFFFF800000001000ULL);
}

void CheckUserCetPrefix(TestState& state) {
    Fixture f({{0x6A0, 0, 4}, {0x6A7, 0, 0x1004}, kFail}, 3, true);
    Check(state, "reason34 accepts the real user CET hardware prefix before a later list fault",
        f.Build() && f.Match() && f.proof.completed_entries == 2 && f.proof.failure_msr == 0xC0000100U &&
        f.proof.policy.cet_user_frame_known && f.data.writes.empty());
    Fixture bad({{0x6A0, 0, 4}, {0x6A7, 0, 0x1002}}, 2, true);
    Check(state, "reason34 identifies the first malformed PL3 value after a successful control load",
        bad.Build() && bad.Match() && bad.proof.completed_entries == 1 && bad.proof.failure_msr == 0x6A7);
    Fixture absent({{0x6A0, 0, 0}, {0x174, 0, 0}}, 2);
    Check(state, "reason34 cannot claim a CET load succeeded before an absent hardware failure",
        !absent.Build() && !absent.proof.ready);
}

void CheckReject(TestState& state) {
    bool rejected = true;
    for (u32 fault = 0; fault < 28; ++fault) {
        Fixture f;
        switch (fault) {
            case 0: f.exit.metadata.Put(kVmcsFieldExitQualification, 0); break;
            case 1: f.exit.metadata.Put(kVmcsFieldExitQualification, 4); break;
            case 2: f.exit.metadata.Put(kVmcsFieldExitQualification, 0x100000001ULL); break;
            case 3: f.exit.raw_reason = 0x80000021U; break;
            case 4: f.exit.metadata.Put(kVmcsFieldExitReason, 34); break;
            case 5: f.exit.guest.Put(kVmcsFieldGuestPat, kPat); break;
            case 6: f.binding.phase = NativeMsrBindingPhase::Consumed; break;
            case 7: f.binding.clear_attempted = true; break;
            case 8: f.binding.observed_address = 0x1000; break;
            case 9: ++f.binding.observed_count; break;
            case 10: ++f.assembly.capture.serial; break;
            case 11: ++f.input.expected.vmcs; break;
            case 12: ++f.input.expected.sequence; break;
            case 13: ++f.input.expected.cpu; break;
            case 14: f.assembly.entry_failure = false; break;
            case 15: f.assembly.ready = false; break;
            case 16: f.plan.image.Put(kVmcsFieldVmentryMsrLoadAddress, 0x1000); break;
            case 17: f.entries[0].value ^= 1; break;
            case 18: f.input.policy.root_restore_known = false; break;
            case 19: ++f.input.expected.epoch; break;
            case 20: ++f.input.expected.capability_generation; break;
            case 21: ++f.input.expected.model_generation; break;
            case 22: f.input.expected.origin = NativeMsrLiveOrigin::Normal01; break;
            case 23: f.input.source.owner = nullptr; break;
            case 24: f.input.source.ticket = nullptr; break;
            case 25: f.input.plan = nullptr; break;
            case 26: f.plan.image.count = kNativeVmcsImageCapacity + 1; break;
            default: f.exit.metadata.count = kNativeVmcsImageCapacity + 1; break;
        }
        rejected &= f.ready && !BuildNativeEntryMsrFailure(f.input, f.proof) && !f.proof.ready && f.proof.guest_msrs.count == 0;
    }
    Check(state, "reason34 refuses invalid index metadata binding payload context and capture identity", rejected);
    Fixture contradiction({{0xC0000080U, 0, 0x801}, kFail}, 2);
    Check(state, "a prefix claimed successful cannot contain an earlier architecturally failing LME change", !contradiction.Build());
    Fixture impossible({{0x277, 0, kOtherPat}}, 1);
    Check(state, "hardware failure of an otherwise proven safe item remains a backend inconsistency", !impossible.Build());
    Fixture stale;
    const bool built = stale.Build();
    ++stale.input.expected.serial;
    Check(state, "consuming a proof requires an independent current capture serial", built && !stale.Match());
    Fixture changed;
    const bool prepared = changed.Build();
    changed.plan.image.Put(kVmcsFieldGuestPat, 0);
    Check(state, "a proof cannot survive modification of its initial02 inheritance baseline", prepared && !changed.Match());
    Fixture replay;
    const bool old = replay.Build();
    Check(state, "a published entry-failure record cannot silently replay or replace the same prefix",
        old && !BuildNativeEntryMsrFailure(replay.input, replay.proof) && replay.Match());
}

void CheckGuestModes(TestState& state) {
    struct Mode { u64 cr0, cr4, efer; u32 secondary; };
    const Mode modes[] = {
        {0x80000021, 0x2000, 0x801, 0},
        {0x80000021, 0x2020, 0x801, 2},
        {0x21, 0x2000, 0x801, 0x82},
        {0x21, 0x2020, 0x901, 0x82},
        {0x20, 0x2000, 0x901, 0x82},
    };
    for (const auto& mode : modes) {
        Fixture f({{0x277, 0, kOtherPat}, {0xC0000080U, 0, 0xC01}, kFail}, 3);
        f.Mode(0, mode.cr0, mode.cr4, mode.efer, mode.secondary);
        Check(state, "non-IA32e reason34 reconstructs the PAT EFER prefix without accepting the written LMA bit",
            f.Build() && f.Match() && f.proof.completed_entries == 2 &&
                f.Value(kVmcsFieldGuestPat) == kOtherPat && f.Value(kVmcsFieldGuestEfer) == 0x801 &&
                f.exit.guest.count == 0 && f.model.cpu.l2_running == 0 && f.owner.pending &&
                f.model.cpu.vmcs[0].state == Vmcs12State::Clear && f.data.writes.empty());
    }
    Fixture dynamic({{0x277, 0, kOtherPat}, {0xC0000080U, 0, 0x901}}, 2);
    dynamic.Mode(0, 0x80000021, 0x2020, 0x801, 2);
    Check(state, "non-IA32e paging rejects a list LME change at the actual failing item",
        dynamic.Build() && dynamic.Match() && dynamic.proof.completed_entries == 1 &&
            dynamic.Value(kVmcsFieldGuestEfer) == 0x801 && dynamic.Value(kVmcsFieldGuestPat) == kOtherPat);
    Fixture contradiction({{0xC0000080U, 0, 0x901}, kFail}, 2);
    contradiction.Mode(0, 0x80000021, 0x2020, 0x801, 2);
    Check(state, "non-IA32e reason34 cannot claim an earlier paging-enabled LME change succeeded",
        !contradiction.Build() && !contradiction.proof.ready && contradiction.proof.guest_msrs.count == 0);
    Fixture unpaged({{0xC0000080U, 0, 0x501}, {0xC0000080U, 0, 0xC01}, kFail}, 3);
    unpaged.Mode(0, 0x20, 0x2000, 0x801, 0x82);
    Check(state, "unrestricted unpaged prefix permits ordered LME changes while LMA stays clear",
        unpaged.Build() && unpaged.Match() && unpaged.proof.completed_entries == 2 &&
            unpaged.Value(kVmcsFieldGuestEfer) == 0x801);
    unpaged.plan.image.Put(kVmcsFieldSecondaryControls, 2);
    Check(state, "an unrestricted failure proof cannot outlive the physical UG control that admitted its mode",
        unpaged.proof.ready && !unpaged.Match());
}

void CheckInvalidGuestModes(TestState& state) {
    for (u32 fault = 0; fault < 14; ++fault) {
        Fixture f({kFail}, 1);
        f.Mode(0, 0x80000021, 0x2020, 0x801, 2);
        switch (fault) {
            case 0: f.Mode(0, 0x80000021, 0x2020, 0xC01, 2); break;
            case 1: f.Mode(0, 0x80000021, 0x2020, 0x901, 2); break;
            case 2: f.Mode(1U << 9, 0x80000021, 0x2020, 0x901, 2); break;
            case 3: f.Mode(1U << 9, 0x80000021, 0x2020, 0xC01, 2); break;
            case 4: f.Mode(1U << 9, 0x21, 0x2020, 0xD01, 0x82); break;
            case 5: f.Mode(1U << 9, 0x80000021, 0x2000, 0xD01, 2); break;
            case 6: f.Mode(0, 0x80000020, 0x2020, 0x801, 0x82); break;
            case 7: f.Mode(0, 0x21, 0x2020, 0x801); break;
            case 8: f.Mode(0, 0x20, 0x2020, 0x801); break;
            case 9: f.Mode(0, 0x80000021, 0x22020, 0x801, 2); break;
            case 10: f.Mode(0, 0x20, 0x2020, 0x801, 0x80); break;
            case 11:
                f.Mode(0, 0x20, 0x2020, 0x801, 0x82);
                f.plan.image.Put(kVmcsFieldPrimaryControls, 0);
                break;
            case 12: f.plan.image.Put(kVmcsFieldEntryControls, 1U << 15); break;
            default: f.plan.image.Put(kVmcsFieldEntryControls, 1U << 14); break;
        }
        Check(state, "reason34 cannot prove a guest mode that would fail before MSR-list loading",
            f.ready && !f.Build() && !f.proof.ready && f.proof.guest_msrs.count == 0,
            std::to_string(fault));
    }
}

void CheckReflection(TestState& state, u32 mode) {
    Fixture f({{0x277, 0, kOtherPat}, {0xC0000080U, 0, mode == 0 ? 0x101ULL : 0xC01ULL}, kFail}, 3);
    if (mode == 1) f.Mode(0, 0x80000021, 0x2020, 0x801, 2);
    if (mode == 2) f.Mode(0, 0x20, 0x2000, 0x901, 0x82);
    const bool built = f.Build();
    NativeHost12Result host{};
    host.status = NativeHost12Status::Valid;
    host.exit_controls = 1U << 9;
    f.plan.virtual_exit = host.exit_controls;
    for (const auto field : {kVmcsFieldHostEsSelector, kVmcsFieldHostSsSelector, kVmcsFieldHostDsSelector,
         kVmcsFieldHostFsSelector, kVmcsFieldHostGsSelector, kVmcsFieldHostFsBase, kVmcsFieldHostGsBase,
         kVmcsFieldHostTrBase, kVmcsFieldHostGdtrBase, kVmcsFieldHostIdtrBase, kVmcsFieldHostSysenterCs,
         kVmcsFieldHostSysenterEsp, kVmcsFieldHostSysenterEip}) host.state.Put(field, 0);
    host.state.Put(kVmcsFieldHostCsSelector, 0x10);
    host.state.Put(kVmcsFieldHostTrSelector, 0x40);
    host.state.Put(kVmcsFieldHostCr0, 0x80000021);
    host.state.Put(kVmcsFieldHostCr3, 0x1000);
    host.state.Put(kVmcsFieldHostCr4, 0x2020);
    host.state.Put(kVmcsFieldHostRsp, 0xFFFF800000003000ULL);
    host.state.Put(kVmcsFieldHostRip, 0xFFFF800000004000ULL);
    NativeVmcsImage source{};
    source.Put(kVmcsFieldEntryControls, (1U << 2) | (1U << 9) | (1U << 14) | (1U << 15));
    source.Put(kVmcsFieldExitControls, 1U << 9);
    for (const auto field : {kVmcsFieldCr0GuestHostMask, kVmcsFieldCr0ReadShadow,
         kVmcsFieldCr4GuestHostMask, kVmcsFieldCr4ReadShadow}) source.Put(field, 0);
    source.Put(kVmcsFieldGuestInterruptibilityInfo, 8);
    f.plan.image.Put(kVmcsFieldGuestInterruptibilityInfo, 0);
    VmxCapabilitySample cpu = f.bank.capabilities;
    cpu.entry_controls.allowed_one = 0xFFFFFFFFU & ~(1U << 20);
    cpu.cr0_fixed0 = 0x80000021;
    cpu.cr0_fixed1 = 0xFFFFFFFF;
    cpu.cr4_fixed0 = 0x2000;
    cpu.cr4_fixed1 = 0x0FFFFFFF;
    NativeReflectionInput input{&host, &f.exit, &source, &f.plan, &cpu,
        {0x80000021, 0x1000, 0x2020, true}, 48, {&f.proof, f.input.expected}};
    NativeReflectionPlan reflection{};
    u64 pat = 0, efer = 0, blocking = 0;
    const auto status = BuildNativeReflectionPlan(input, reflection);
    Check(state, "reason34 reflection consumes only proven MSR prefix state and preserves pre-entry L1 NMI blocking",
        built && status == NativeReflectionStatus::Success && reflection.image.Get(kVmcsFieldGuestPat, pat) && pat == kOtherPat &&
            reflection.image.Get(kVmcsFieldGuestEfer, efer) && efer == (mode == 0 ? 0x501ULL : 0xD01ULL) &&
            reflection.image.Get(kVmcsFieldGuestInterruptibilityInfo, blocking) && blocking == 8);
    Check(state, "reason34 ownership needs a typed proof and independent capture key",
        built && ClassifyNativeReflectionExit(f.exit, f.plan, nullptr, 0, 0) == NativeReflectionOwner::BackendFailure &&
            ClassifyNativeReflectionExit(f.exit, f.plan, nullptr, 0, 0, input.entry_msr_failure) == NativeReflectionOwner::L1);
    ++input.entry_msr_failure.expected.serial;
    Check(state, "a stale serial cannot publish even HOST-load-only failure reflection",
        BuildNativeReflectionPlan(input, reflection) == NativeReflectionStatus::InvalidInput && reflection.image.count == 0);
}

}  // namespace

void RunNativeMsrEntryFailureContract(const fs::path& root, TestState& state) {
    CheckUserCetPrefix(state);
    CheckPrefix(state);
    CheckReject(state);
    CheckGuestModes(state);
    CheckInvalidGuestModes(state);
    for (u32 mode = 0; mode < 3; ++mode) CheckReflection(state, mode);
    const auto actual = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    Check(state, "actual reason34 provenance is captured after the independent assembly serial before exit dispatch",
        ContainsInOrder(actual, {"ObserveNativeEntryMsrs02(vcpu)", "CaptureNativeMsrLive02(vcpu, context, true)",
            "CaptureNativeEntryMsrFailure02(vcpu)"}));
    Check(state, "actual failed or short-circuited capture invalidates the previous proof before dispatch",
        ContainsInOrder(actual, {"entry.entry_msr_failure.ready = false", "const bool captured = !prefix_failed", "DispatchOwnedExit"}));
    const auto binding = ReadText(root / "src/vmx/native_msr_entry_binding.cpp", state);
    Check(state, "actual reason34 consumers derive the current serial independently and recheck physical ownership",
        ContainsInOrder(binding, {"GetNativeEntryMsrFailureView02", "CaptureIdentity(vcpu)", "access.ReadCurrent(current)",
            "IsNativeMsrHostSource", "MatchNativeEntryMsrFailure", "access.ReadCurrent(current)", "view = candidate"}));
    Check(state, "normal exit provenance invalidates the proof without clearing its full failure-only storage",
        ContainsInOrder(binding, {"bool CaptureNativeEntryMsrFailure02", "entry.entry_msr_failure.ready = false",
            "entry.exit_capture.raw_reason != 0x80000022U) return true", "entry.entry_msr_failure = {}"}));
}

}  // namespace knhv_tests
