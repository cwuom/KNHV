#include "test_support.h"
#include "nested_test_fixture.h"
#include "native_msr_transfer_fixture.h"
#include "knhv_native_msr_exit_binding.h"
#include "../src/nested/nested_internal.h"

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u32 kRootEntry = (1U << 2) | (1U << 14) | (1U << 15);
constexpr u32 kRootExit = (1U << 2) | (1U << 9) | (0xFU << 18);

struct Fixture {
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    msr_transfer::Fixture data;
    NativeHost12Snapshot host{};
    NativeVmxMsrBank bank = BuildTestNativeVmxMsrBank();
    NativeVmcsImage source01{};
    NativeVmxAbortState abort{};
    NativeExitMsrBindInput input{};
    NativeMsrExitArea area{};
    bool ready = false;

    explicit Fixture(bool store = true, bool load = true, bool entry = false) {
        ready = model.Start() && model.EntryState() && BindNestedEntryCoordinator(owner, model.cpu, 7, 3);
        constexpr u32 counts[] = {kVmcsFieldVmentryMsrLoadCount, kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount};
        constexpr u32 addresses[] = {kVmcsFieldVmentryMsrLoadAddress, kVmcsFieldVmexitMsrStoreAddress, kVmcsFieldVmexitMsrLoadAddress};
        const bool active[] = {entry, store, load};
        for (u32 kind = 0; kind < 3; ++kind) {
            const u64 address = active[kind] ? 0x1000ULL + kind * 16 : 0;
            const u32 count = active[kind] ? kind + 1 : 0;
            ready &= model.WriteField(counts[kind], count).status == HvStatus::Success &&
                model.WriteField(addresses[kind], address).status == HvStatus::Success;
            data.Table(static_cast<NativeMsrListKind>(kind), address, count);
            source01.Put(counts[kind], 0);
        }
        host.ready = true;
        host.generation = bank.capabilities.generation;
        host.logical_index = bank.capabilities.logical_index;
        host.capabilities.physical_bits = 48;
        host.vmx_misc_known = true;
        source01.Put(kVmcsFieldEntryControls, kRootEntry);
        source01.Put(kVmcsFieldExitControls, kRootExit);
        data.input.vmx_basic = bank.capabilities.vmx_basic;
        ready &= PreflightNativeMsrLists(data.input, data.preflight);
        input = {&owner, &ticket, &data.preflight, &host, &bank, &source01, &abort,
            {host.generation, owner.epoch, owner.sequence, model.cpu.current_vmcs_gpa, owner.logical_index, model.cpu.generation}};
    }
    bool Describe() { return ready && DescribeNativeExitMsrArea(input, area); }
    bool Prepare() {
        nested_internal::NativeOperandContext operands{};
        operands.validate_entry = [](void*, const NestedVcpu&, const NestedVmcs12&) { return nested_internal::NativeEntryDecision::Ready; };
        operands.read_entry_interruptibility = [](void*, u64& value) { value = 0; return true; };
        const auto launch = NestedFixture::Instruction(VmxOpcode::Vmlaunch);
        return ready && nested_internal::DispatchNestedPreparedWithOperands(owner, &launch, ticket, &operands).action == NestedAction::EnterL2;
    }
};

struct Hardware {
    bool owned = true;
    u64 current = 0x9000;
    u64 values[4]{};
    u32 failed_field = ~u32{0};
    u32 currents = 0;
    bool final_failure = false, lose_final_identity = false;
    bool Identity() const { return owned; }
    bool ReadCurrent(u64& frame) {
        frame = current;
        ++currents;
        if (lose_final_identity && currents == 2) owned = false;
        return !(final_failure && currents == 2);
    }
    bool ReadField(u32 field, u64& value) const {
        constexpr u32 fields[] = {kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount,
            kVmcsFieldVmexitMsrStoreAddress, kVmcsFieldVmexitMsrLoadAddress};
        for (u32 index = 0; index < 4; ++index) if (fields[index] == field) { value = values[index]; return field != failed_field; }
        return false;
    }
};

void CheckViews(TestState& state) {
    for (const u32 selected : {1U, 2U, 3U, 7U}) {
        Fixture f((selected & 1U) != 0, (selected & 2U) != 0, (selected & 4U) != 0);
        const bool candidate = f.Describe();
        Check(state, "exit software views bind preflight identity and retain normalized overlapping original ranges without reading payload",
            candidate && f.area.ready && f.area.source.ranges[1].count == ((selected & 1U) != 0 ? 2U : 0U) &&
                f.area.capability_generation == f.host.generation && f.area.cpu == 3 && f.data.reads == 0 && f.data.stores == 0);
        Check(state, "prepared exit views advance only the frozen candidate sequence and reuse its preflight",
            candidate && f.Prepare() && f.Describe() && f.input.source.sequence + 1 == f.ticket.sequence && f.data.reads == 0);
    }
    bool refused = true;
    for (u32 fault = 0; fault < 20; ++fault) {
        Fixture f;
        switch (fault) {
            case 0: ++f.input.source.sequence; break;
            case 1: ++f.input.source.capability_generation; break;
            case 2: ++f.input.source.epoch; break;
            case 3: ++f.input.source.cpu; break;
            case 4: ++f.input.source.model_generation; break;
            case 5: f.input.source.region_gpa += 0x1000; break;
            case 6: f.data.preflight.access.in_flight = true; break;
            case 7: f.data.preflight.access.step = NativeMsrTransferStep::ReadEntry; break;
            case 8: ++f.data.preflight.checked_lists; break;
            case 9: ++f.data.preflight.checked_bytes; break;
            case 10: f.host.ready = false; break;
            case 11: f.source01.Put(kVmcsFieldExitMsrLoadCount, 1); break;
            case 12: f.source01.Put(kVmcsFieldExitControls, kRootExit & ~(1U << 19)); break;
            case 13: f.abort.write_attempted = true; break;
            case 14: f.bank.capabilities.feature_control |= 2; break;
            case 15: f.owner.quarantined = true; break;
            case 16: f.input.preflight = nullptr; break;
            case 17: f.model.WriteField(kVmcsFieldVmexitMsrLoadAddress, 0x3000); break;
            case 18: f.host.vmx_misc = 1; break;
            default: f.host.capabilities.physical_bits = 47; break;
        }
        f.area.ready = true;
        refused &= f.ready && !DescribeNativeExitMsrArea(f.input, f.area) && !f.area.ready;
    }
    Check(state, "exit views refuse old preflight identity policy descriptors unsupported recovery and nonvirgin abort state", refused);
    Fixture stale;
    const bool prepared = stale.Prepare();
    ++stale.ticket.sequence;
    Check(state, "a stale prepared ticket cannot relabel a candidate exit permit", prepared && !stale.Describe());
}

void CheckPreflight(TestState& state) {
    Fixture f;
    Check(state, "successful preflight seals complete descriptor and policy values independently of the mutable input plan",
        f.ready && AreNativeMsrPreflightDescriptorsValid(f.data.input, f.data.preflight) &&
            f.data.preflight.lists.ranges[1].address == 0x1010 && f.data.preflight.lists.ranges[2].count == 3);
    f.data.plan.ranges[1].address += 16;
    Check(state, "equal byte counts cannot authorize a different table after preflight",
        !AreNativeMsrPreflightDescriptorsValid(f.data.input, f.data.preflight) && f.data.preflight.lists.ranges[1].address == 0x1010);
    bool dirty = true;
    for (u32 fault = 0; fault < 4; ++fault) {
        msr_transfer::Fixture old;
        old.Table(NativeMsrListKind::ExitStore, 0x1000, 1);
        if (fault == 0) old.preflight.checked_bytes = 1;
        if (fault == 1) old.preflight.checked_lists = 1;
        if (fault == 2) old.preflight.access.in_flight = true;
        if (fault == 3) old.preflight.lists.ranges[1].count = 1;
        dirty &= !PreflightNativeMsrLists(old.input, old.preflight) && old.checks.empty();
    }
    Check(state, "dirty idle preflight records cannot be overwritten or reused as execution evidence", dirty);
    msr_transfer::Fixture mutation;
    mutation.Table(NativeMsrListKind::ExitStore, 0x1000, 1);
    mutation.input.memory.check = [](void* context, u64 address, u32 length, NativeMemoryAccess mode) {
        auto& current = *static_cast<msr_transfer::Fixture*>(context);
        const auto result = msr_transfer::Fixture::CheckMemory(context, address, length, mode);
        if (current.checks.size() == 1) current.plan.ranges[1].address += 16;
        return result;
    };
    Check(state, "a descriptor change during preflight cannot publish a successful snapshot for another range",
        !PreflightNativeMsrLists(mutation.input, mutation.preflight) && mutation.preflight.status == NativeMsrTransferStatus::BackendFailure &&
            mutation.preflight.lists.status == NativeMsrListsStatus::InvalidInput && mutation.reads == 0 && mutation.stores == 0);
    msr_transfer::Fixture fresh;
    fresh.Table(NativeMsrListKind::ExitStore, 0x1000, 1);
    fresh.Table(NativeMsrListKind::ExitLoad, 0x1000, 1);
    fresh.Entry(0x1000, 0x174, 1);
    const bool checked = PreflightNativeMsrLists(fresh.input, fresh.preflight);
    fresh.Entry(0x1000, 0x175, 2);
    fresh.values[0x175] = 0xFFFF800000001000ULL;
    NativeMsrTransferState store{}, load{};
    Check(state, "exit payload remains fresh after preflight and aliased load observes the just-stored value",
        checked && ExecuteNativeMsrList(fresh.input, NativeMsrListKind::ExitStore, store) &&
            ExecuteNativeMsrList(fresh.input, NativeMsrListKind::ExitLoad, load) && fresh.writes.size() == 1 &&
            fresh.writes[0].index == 0x175 && fresh.writes[0].value == 0xFFFF800000001000ULL);
    msr_transfer::Fixture unused;
    unused.Table(NativeMsrListKind::EntryLoad, ~u64{0}, 0);
    unused.Table(NativeMsrListKind::ExitLoad, 0x1000, 1);
    Check(state, "preflight normalizes ignored zero-count addresses without imposing physical bounds on them",
        PreflightNativeMsrLists(unused.input, unused.preflight) && unused.preflight.lists.ranges[0].address == 0 &&
            AreNativeMsrPreflightDescriptorsValid(unused.input, unused.preflight));
    bool policy = true;
    for (const bool misc : {false, true}) {
        msr_transfer::Fixture current;
        current.Table(NativeMsrListKind::ExitLoad, 0x1000, 1);
        struct PolicyChange { msr_transfer::Fixture* data; bool misc; };
        PolicyChange policy_change{&current, misc};
        current.input.memory.context = &policy_change;
        current.input.memory.read = nullptr;
        current.input.memory.write = nullptr;
        current.input.memory.check = [](void* context, u64 address, u32 length, NativeMemoryAccess mode) {
            const auto& change = *static_cast<const PolicyChange*>(context);
            auto& data = *change.data;
            const auto status = msr_transfer::Fixture::CheckMemory(change.data, address, length, mode);
            if (change.misc) ++data.input.vmx_misc;
            else --data.input.physical_bits;
            return status;
        };
        policy &= !PreflightNativeMsrLists(current.input, current.preflight) &&
            current.preflight.status == NativeMsrTransferStatus::BackendFailure &&
            current.preflight.lists.status == NativeMsrListsStatus::InvalidInput;
    }
    Check(state, "preflight cannot publish a snapshot after the callback changes a still-valid descriptor policy", policy);
}

void CheckHardware(TestState& state) {
    Hardware ops;
    NativeExitMsrHardwareCheck check{};
    Check(state, "the physical exit-list guard proves all four zero fields on the expected current02",
        VerifyNativeExitMsrHardware(ops, 0x9000, check) && check.status == NativeExitMsrCheckStatus::Success);
    bool stopped = true;
    for (u32 fault = 0; fault < 11; ++fault) {
        Hardware bad;
        NativeExitMsrHardwareCheck record{};
        if (fault < 4) bad.values[fault] = 1;
        if (fault >= 4 && fault < 8) {
            constexpr u32 fields[] = {kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount,
                kVmcsFieldVmexitMsrStoreAddress, kVmcsFieldVmexitMsrLoadAddress};
            bad.failed_field = fields[fault - 4];
        }
        if (fault == 8) bad.owned = false;
        if (fault == 9) bad.current = 0x5000;
        if (fault == 10) bad.final_failure = true;
        stopped &= !VerifyNativeExitMsrHardware(bad, 0x9000, record) && record.status == NativeExitMsrCheckStatus::Failed;
    }
    Check(state, "a bad physical exit field read current pointer or identity never authorizes hardware execution", stopped);
    Hardware final;
    final.lose_final_identity = true;
    NativeExitMsrHardwareCheck lost{};
    const bool denied = !VerifyNativeExitMsrHardware(final, 0x9000, lost);
    const auto step = lost.step;
    final.owned = true;
    final.lose_final_identity = false;
    Check(state, "final identity failure retains the failed proof and cannot be replayed by repairing the backend",
        denied && lost.status == NativeExitMsrCheckStatus::Failed &&
            !VerifyNativeExitMsrHardware(final, 0x9000, lost) && lost.step == step && final.currents == 2);
}

void CheckCapture(TestState& state) {
    Hardware hardware;
    NativeExitMsrHardwareCheck checked{};
    const bool verified = VerifyNativeExitMsrHardware(hardware, 0x9000, checked);
    const NativeMsrLiveIdentity identity{19, 7, 11, 3, 0x9000, 3, 9, NativeMsrLiveOrigin::Normal02};
    NativeMsrExitAssembly source{};
    source.capture = identity;
    source.ready = true;
    checked.capture = identity;
    checked.scope = NativeExitMsrScope::Capture;
    Check(state, "only the physical zero-field proof bound to this capture serial can authorize software exit producers",
        verified && IsNativeExitMsrCaptureReady(checked, identity, source, false));
    bool rejected = true;
    for (u32 fault = 0; fault < 7; ++fault) {
        auto proof = checked;
        auto key = identity;
        auto assembly = source;
        if (fault == 0) proof.scope = NativeExitMsrScope::Stage;
        if (fault == 1) proof.scope = NativeExitMsrScope::Resume;
        if (fault == 2) ++key.serial;
        if (fault == 3) proof.observed[2] = 1;
        if (fault == 4) assembly.ready = false;
        if (fault == 5) assembly.entry_failure = true;
        if (fault == 6) proof.status = NativeExitMsrCheckStatus::Failed;
        rejected &= !IsNativeExitMsrCaptureReady(proof, key, assembly, false);
    }
    Check(state, "Stage resume stale source mismatched failure mode or changed physical fields cannot become Capture proof", rejected);
    source.entry_failure = true;
    Check(state, "bit31 capture proof uses its independent assembly identity without requiring a normal guest snapshot",
        verified && IsNativeExitMsrCaptureReady(checked, identity, source, true));
}

}  // namespace

void RunNativeMsrExitBindingContract(const fs::path& root, TestState& state) {
    CheckViews(state); CheckPreflight(state); CheckHardware(state); CheckCapture(state);
    const auto entry = ReadText(root / "src/vmx/native_nested_entry.cpp", state);
    Check(state, "candidate exit-only and mixed views rebuild once after preflight while pending preparation reuses its old proof",
        ContainsInOrder(entry, {"entry.coordinator.pending && (store_count", "DescribeNativeExitMsrs01", "input.exit_msrs = &exits",
            "BuildNativeVmcs02Plan(entry.source01, input, entry.plan02)", "!entry.coordinator.pending", "PreflightNativeMsrListCandidate",
            "input.entry_msrs = &area", "input.exit_msrs = &exits", "BuildNativeVmcs02Plan(entry.source01, input, entry.plan02)"}));
    Check(state, "physical exit fields are checked after programming and before continuation is published",
        ContainsInOrder(entry, {"entry.programming = knhv::ProgramNativeVmcs02", "VerifyNativeExitMsrLists02",
            "ArmPreparedNativeEntryMsrs02", "entry.continuation_valid = true"}));
    const auto exit = ReadText(root / "src/vmx/native_nested_exit.cpp", state);
    Check(state, "capture checks physical exit lists on its new MSR serial before publishing entry-failure provenance",
        ContainsInOrder(exit, {"CaptureNativeMsrLive02(vcpu, context, true)", "NativeExitMsrScope::Capture", "CaptureNativeEntryMsrFailure02(vcpu)"}));
    Check(state, "resume context rechecks zero exit fields before altering guest context or arming resume",
        ContainsInOrder(exit, {"CommitContext(const knhv::NativeContinuePlan", "NativeExitMsrScope::Resume", "ApplyContext(plan.context"}));
    const auto actual = ReadText(root / "src/vmx/native_msr_exit_binding.cpp", state);
    Check(state, "actual Stage capture and resume maintain distinct control and current capture scopes without entry-shadow storage",
        ContainsInOrder(actual, {"if (scope == NativeExitMsrScope::Stage)", "NativeVmEntryPhase::Root01", "control->sequence < entry.ticket.sequence",
            "NativeVmEntryPhase::Pending02", "IsNativeMsrHostSource", "NativeContinueStep::Context"}) && !Contains(actual, "entry_msr_shadow_buffer"));
    const auto store = ReadText(root / "src/vmx/native_msr_exit_store.cpp", state);
    const auto load = ReadText(root / "src/vmx/native_msr_exit_load.cpp", state);
    Check(state, "both software exit producers require the independently verified current capture before physical table access",
        Contains(store, "IsNativeExitMsrCaptureVerified(vcpu)") && Contains(load, "IsNativeExitMsrCaptureVerified(vcpu)"));
}

}  // namespace knhv_tests
