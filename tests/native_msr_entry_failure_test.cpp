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
            u64 qualification = 3) {
        const u32 count = static_cast<u32>(table.size());
        ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 7, 3);
        ready &= model.WriteField(kVmcsFieldVmentryMsrLoadAddress, 0x1000).status == HvStatus::Success &&
            model.WriteField(kVmcsFieldVmentryMsrLoadCount, count).status == HvStatus::Success;
        host.ready = true;
        host.generation = bank.capabilities.generation;
        host.logical_index = bank.capabilities.logical_index;
        host.capabilities.linear_bits = 48;
        host.capabilities.efer_allowed = 0xD01;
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
        plan.image.Put(kVmcsFieldGuestCr0, 0x80000021);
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

void CheckReflection(TestState& state) {
    Fixture f;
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
            reflection.image.Get(kVmcsFieldGuestEfer, efer) && efer == 0x501 &&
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
    CheckPrefix(state);
    CheckReject(state);
    CheckReflection(state);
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
