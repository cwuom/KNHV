#include "test_support.h"
#include "nested_test_fixture.h"
#include "knhv_native_entry_start.h"
#include "knhv_native_nested_runtime.h"
#include "knhv_native_vmx_profile.h"
#include "knhv_native_reflection_context.h"
#include "../src/nested/nested_internal.h"

#include <array>

namespace knhv_tests {
namespace {
using namespace knhv;

struct Context {
    u64 GuestRip = 1, GuestRsp = 2, Rflags = 3, GuestCs = 0, GuestSs = 0;
    u64 GuestCr0 = 0, GuestCr3 = 0, GuestCr4 = 0, GuestFsBase = 0, GuestGsBase = 0;
    u64 GuestEfer = 0, GuestPat = 0, GuestSysenterCs = 0, GuestSysenterEsp = 0, GuestSysenterEip = 0;
    u64 GuestDr7 = 0, GuestDebugctl = 0, GuestSCet = 0, GuestSsp = 0, GuestInterruptSspTable = 0;
    u64 GuestKernelGsBase = 0xA1, GuestXcr0 = 0xA2, GuestXss = 0xA3;
    std::array<u64, 15> registers{};
    std::array<u8, 4096> xstate{};
};

struct Fixture {
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NestedEntryTicket ticket{};
    NativeVmEntryControl control{};
    NativeVmcs02Plan plan{};
    NativeEntryStartInput input{&owner, &ticket, &control, &plan, 0x8000, 0x1000, 0x2000, 1};
    Context context{};
    bool ready = false;

    explicit Fixture(bool resume = false, u32 flags = 0, bool hardware = false) {
        ready = model.Start() && model.EntryState();
        auto admission = model.cpu.admission;
        admission.flags = flags;
        if (hardware) admission.generation = 7;
        ready &= BindNestedAdmission(&model.cpu, &admission) && BindNestedEntryCoordinator(owner, model.cpu, 7, 3);
        if (resume) model.cpu.vmcs[0].state = Vmcs12State::Launched;
        nested_internal::NativeOperandContext operands{};
        operands.read_entry_interruptibility = [](void*, u64& blocking) { blocking = 0; return true; };
        operands.validate_entry = [](void*, const NestedVcpu&, const NestedVmcs12&) {
            return nested_internal::NativeEntryDecision::Ready;
        };
        const auto instruction = NestedFixture::Instruction(resume ? VmxOpcode::Vmresume : VmxOpcode::Vmlaunch);
        ready &= nested_internal::DispatchNestedPreparedWithOperands(owner, &instruction, ticket, &operands).action == NestedAction::EnterL2;
        ready &= InitializeNativeVmEntryControl(control, input.owner_cookie, input.vmcs01);
        for (const u32 field : native_vmcs_state_detail::kCoreFields) plan.image.Put(field, 0);
        plan.image.Put(kVmcsFieldGuestRip, 0x3000);
        plan.image.Put(kVmcsFieldGuestRsp, 0x4000);
        plan.image.Put(kVmcsFieldGuestRflags, 0x202);
        context.registers.fill(0xABCDEF);
        context.xstate.fill(0x53);
    }
};

struct StartOps {
    Fixture& fixture;
    u64 current = 0x2000;
    u32 currents = 0, commits = 0;
    u32 failed_current = 0;
    bool identity = true, fail_context = false, lose_identity = false;
    u32 change_ticket = 0;

    bool Identity() const { return identity; }
    bool ReadCurrent(u64& frame) { frame = current; return ++currents != failed_current; }
    bool CommitContext(const NativeVmcsImage& image) {
        ++commits;
        if (lose_identity) identity = false;
        if (change_ticket == 1) { ++fixture.owner.sequence; ++fixture.ticket.sequence; }
        if (change_ticket == 2) { ++fixture.owner.epoch; ++fixture.ticket.epoch; }
        return !fail_context && ApplyNativeReflectionContext(image, fixture.context);
    }
};

void CheckCommit(TestState& state) {
    for (const bool resume : {false, true}) {
        Fixture f(resume);
        StartOps ops{f};
        const auto inherited = f.context;
        Check(state, "initial entry fixtures have a real frozen ticket before testing publication", f.ready);
        const auto result = CommitNativeEntryStart(ops, f.input);
        Check(state, "an authorized initial physical entry commits02 Context then arms a clear page without committing virtual launch",
            f.ready && result.armed && result.context_committed && result.step == NativeEntryStartStep::Complete &&
                f.control.action == NativeVmEntryAction::Launch02 && f.control.phase == NativeVmEntryPhase::Pending02 &&
                f.control.sequence == f.ticket.sequence && f.owner.pending && !f.owner.quarantined && f.model.cpu.l2_running == 0 &&
                f.model.cpu.vmcs[0].state == (resume ? Vmcs12State::Launched : Vmcs12State::Clear) &&
                f.context.GuestRip == 0x3000 && f.context.GuestRsp == 0x4000 && f.context.Rflags == 0x202);
        Check(state, "initial02 Context preserves every inherited GPR XSTATE and nonVMCS MSR value",
            f.context.registers == inherited.registers && f.context.xstate == inherited.xstate &&
                f.context.GuestKernelGsBase == 0xA1 && f.context.GuestXcr0 == 0xA2 && f.context.GuestXss == 0xA3);
        const auto second = CommitNativeEntryStart(ops, f.input);
        Check(state, "an already armed entry cannot repeat Context publication or relabel its ticket",
            result.armed && !second.armed && ops.commits == 1 && f.control.sequence == f.ticket.sequence);
    }
    Fixture synthetic(false, kNestedAdmissionDecisionSynthetic);
    StartOps software{synthetic};
    Check(state, "a synthetic laboratory admission never authorizes a physical initial entry",
        synthetic.ready && !CommitNativeEntryStart(software, synthetic.input).armed && software.currents == 0 && software.commits == 0);
    Fixture management;
    management.owner.admission.flags = kNestedAdmissionDecisionManagementOnly;
    management.model.cpu.admission.flags = kNestedAdmissionDecisionManagementOnly;
    StartOps blocked{management};
    Check(state, "management admission cannot arm02 even when the candidate and frozen transaction are otherwise ready",
        management.ready && !CommitNativeEntryStart(blocked, management.input).armed && blocked.commits == 0);
}

void CheckRejected(TestState& state) {
    bool refused = true;
    for (u32 fault = 0; fault < 10; ++fault) {
        Fixture f;
        StartOps ops{f};
        if (fault == 0) ++f.input.capability_generation;
        if (fault == 1) ++f.input.owner_cookie;
        if (fault == 2) ++f.ticket.sequence;
        if (fault == 3) f.model.cpu.vmcs[0].fields[0] ^= 1;
        if (fault == 4) f.input.vmcs02 = f.input.vmcs01;
        if (fault == 5) ops.current = 0x9000;
        if (fault == 6) ops.identity = false;
        if (fault == 7) ops.failed_current = 1;
        if (fault == 8) f.plan.image.count = 0;
        if (fault == 9) f.control.sequence = f.ticket.sequence;
        const auto result = CommitNativeEntryStart(ops, f.input);
        refused &= f.ready && !result.armed && !result.context_committed && ops.commits == 0 &&
            f.control.phase == NativeVmEntryPhase::Root01 && f.owner.quarantined;
    }
    Check(state, "old generations foreign control stale frozen identity and wrong physical ownership stop before Context", refused);
    bool stopped = true;
    for (u32 fault = 0; fault < 3; ++fault) {
        Fixture f;
        StartOps ops{f};
        if (fault == 0) ops.fail_context = true;
        if (fault == 1) ops.failed_current = 2;
        if (fault == 2) ops.lose_identity = true;
        const auto result = CommitNativeEntryStart(ops, f.input);
        stopped &= f.ready && !result.armed && ops.commits == 1 && f.owner.quarantined &&
            f.control.phase == NativeVmEntryPhase::Root01 && f.owner.pending;
    }
    Check(state, "partial Context final current failure or final identity loss never publishes an executable Arm", stopped);
    bool pinned = true;
    for (u32 mutation = 1; mutation <= 2; ++mutation) {
        Fixture f;
        StartOps ops{f};
        ops.change_ticket = mutation;
        pinned &= !CommitNativeEntryStart(ops, f.input).armed && f.control.phase == NativeVmEntryPhase::Root01 && f.owner.quarantined;
    }
    Check(state, "a callback cannot replace the original entry epoch or sequence by changing owner and ticket together", pinned);
}

struct FailureOps {
    u64 current = 0x2000, error = 7;
    u32 currents = 0, fields = 0, failed_current = 0;
    bool identity = true, fail_error = false, lose_final = false;
    NativeVmEntryControl* changed_control = nullptr;
    u32 mutation = 0;
    bool Identity() const { return identity && !(lose_final && currents >= 2); }
    bool ReadCurrent(u64& frame) {
        if (mutation == 2 && currents == 0) { changed_control->expected_vmcs = 0x9000; current = 0x9000; }
        frame = current;
        return ++currents != failed_current;
    }
    bool ReadField(u32 field, u64& value) {
        ++fields;
        if (mutation == 1) changed_control->action = NativeVmEntryAction::Resume02;
        value = error;
        return !fail_error && field == 0x4400;
    }
};

void CheckFailures(TestState& state) {
    Fixture f;
    StartOps start{f};
    const bool armed = CommitNativeEntryStart(start, f.input).armed;
    FailureOps valid;
    const auto zf = CaptureNativePhysicalEntryFailure(valid, f.control, f.input.owner_cookie, kRflagsZero, 1);
    Check(state, "a physical ZF failure reads only the current02 instruction error and does not synthesize a virtual completion",
        f.ready && armed && zf.status == NativePhysicalFailureStatus::Captured && zf.error_read && zf.instruction_error == 7 &&
            zf.sequence == f.ticket.sequence && valid.fields == 1 && valid.currents == 2 && f.owner.pending &&
            f.model.cpu.vmcs[0].state == Vmcs12State::Clear);
    FailureOps invalid;
    const auto cf = CaptureNativePhysicalEntryFailure(invalid, f.control, f.input.owner_cookie, kRflagsCarry, 1);
    Check(state, "a physical CF failure never reads an architecturally undefined instruction error",
        armed && cf.status == NativePhysicalFailureStatus::Captured && !cf.error_read && invalid.fields == 0 && invalid.currents == 2);
    bool rejected = true;
    for (u32 fault = 0; fault < 9; ++fault) {
        FailureOps ops;
        auto control = f.control;
        u64 flags = kRflagsZero, kind = 1;
        if (fault == 0) flags = kRflagsCarry | kRflagsZero;
        if (fault == 1) flags = 0;
        if (fault == 2) kind = 0;
        if (fault == 3) ops.current = 0x1000;
        if (fault == 4) ops.fail_error = true;
        if (fault == 5) ops.failed_current = 2;
        if (fault == 6) ops.lose_final = true;
        if (fault == 7) control.phase = NativeVmEntryPhase::Aborted02;
        if (fault == 8) ops.error = 1ULL << 32;
        rejected &= CaptureNativePhysicalEntryFailure(ops, control, f.input.owner_cookie, flags, kind).status !=
            NativePhysicalFailureStatus::Captured;
    }
    Check(state, "physical failure capture rejects unexpected flags actions stale ownership failed reads and lost final identity", rejected);
    bool unchanged = true;
    for (u32 mutation = 1; mutation <= 2; ++mutation) {
        auto control = f.control;
        FailureOps ops;
        ops.changed_control = &control;
        ops.mutation = mutation;
        unchanged &= CaptureNativePhysicalEntryFailure(ops, control, f.input.owner_cookie, kRflagsZero, 1).status !=
            NativePhysicalFailureStatus::Captured;
    }
    Check(state, "a capture callback cannot switch the initial action or move the observation to another current frame", unchanged);
    bool arithmetic = true;
    for (const u64 bit : {1ULL << 2, 1ULL << 4, 1ULL << 7, 1ULL << 11}) {
        FailureOps ops;
        arithmetic &= CaptureNativePhysicalEntryFailure(ops, f.control, f.input.owner_cookie, kRflagsZero | bit, 1).status !=
            NativePhysicalFailureStatus::Captured && ops.currents == 0 && ops.fields == 0;
    }
    Check(state, "VMfail evidence refuses PF AF SF or OF which the physical instruction must have cleared", arithmetic);
    f.control.action = NativeVmEntryAction::Resume02;
    FailureOps resume;
    resume.error = 8;
    const auto resuming = CaptureNativePhysicalEntryFailure(resume, f.control, f.input.owner_cookie, kRflagsZero, 0);
    Check(state, "a physical resume failure retains HOST01 error8 as backend evidence without rolling back an earlier L2 run",
        armed && resuming.status == NativePhysicalFailureStatus::Captured && resuming.instruction_error == 8 && f.owner.pending);
}

void CheckHardwareBinding(TestState& state) {
    NestedFixture model;
    NestedEntryCoordinator owner{};
    NativeVmEntryControl control{};
    auto raw = BuildTestNativeVmxMsrBank();
    raw.capabilities.exit_controls.allowed_one |= 1U << 9;
    raw.values[0x483 - kNativeVmxMsrFirst] |= 1ULL << 41;
    raw.values[0x48F - kNativeVmxMsrFirst] |= 1ULL << 41;
    NativeVmxMsrBank profile{};
    const u64 generation = raw.capabilities.generation;
    const u32 cpu = raw.capabilities.logical_index;
    constexpr u64 cookie = 0xFFFF800000008000ULL, frame = 0xFFFF800000010000ULL;
    const bool initialized = BindNestedEntryCoordinator(owner, model.cpu, 5, cpu) &&
        InitializeNativeVmEntryControl(control, cookie, 0x1000) &&
        BuildNativeNestedVmxProfile(raw, generation, cpu, profile);
    NativeNestedEngineSource source{&owner, &control, &profile, cookie, frame, 0x1000, 0x2000, 0x1000,
        generation, cpu, cpu, kNativeNestedRequiredResources};
    NativeNestedEngineBinding binding{};
    const bool bound = initialized && BindNativeNestedEngine(source, binding);
    Check(state, "hardware engine binding requires an owned current01 and every completed per-CPU resource check",
        bound && binding.ready && binding.epoch == owner.epoch && binding.cpu == cpu &&
        binding.generation == generation && binding.coordinator == &owner && binding.model == &model.cpu);
    auto admission = model.cpu.admission;
    admission.flags = 0;
    admission.generation = owner.epoch;
    const bool admitted = BindNestedAdmission(&model.cpu, &admission);
    Check(state, "local hardware binding becomes executable only at the published generation",
        bound && admitted && !IsNativeNestedEngineLive(binding, profile, cookie, 0) &&
        !IsNativeNestedEngineLive(binding, profile, cookie, generation + 1) &&
        IsNativeNestedEngineLive(binding, profile, cookie, generation));
    owner.quarantined = true;
    Check(state, "quarantining the owning entry coordinator immediately revokes hardware admission",
        bound && !IsNativeNestedEngineLive(binding, profile, cookie, generation));
    owner.quarantined = false;
    for (u32 bit = 0; bit < 8; ++bit) {
        auto incomplete = source;
        incomplete.resources &= ~(1U << bit);
        NativeNestedEngineBinding refused{};
        Check(state, "an incomplete hardware resource set cannot bind even with a valid VMCS02 selection check",
            initialized && !BindNativeNestedEngine(incomplete, refused) && !refused.ready);
    }
    for (u32 fault = 0; fault < 7; ++fault) {
        auto stale = source;
        if (fault == 0) ++stale.generation;
        if (fault == 1) ++stale.current_cpu;
        if (fault == 2) stale.current_vmcs = stale.vmcs02;
        if (fault == 3) stale.vmcs02 = stale.vmcs01;
        if (fault == 4) stale.frame += 1;
        if (fault == 5) stale.owner += 8;
        if (fault == 6) stale.resources |= 1U << 31;
        NativeNestedEngineBinding refused{};
        Check(state, "foreign current VMCS CPU generation owner or frame cannot acquire hardware entry",
            initialized && !BindNativeNestedEngine(stale, refused) && !refused.ready);
    }
    auto same = profile;
    Check(state, "virtual capability queries choose the projected bank even before hardware entry is published",
        initialized && SelectNativeNestedVmxMsrs(raw, profile, generation, cpu, false) == &profile &&
        SelectNativeNestedVmxMsrs(raw, profile, generation, cpu, true) == &profile);
    NativeVmxMsrBank unavailable{};
    Check(state, "a bound engine with lost virtual capability data never falls back to a different raw contract",
        initialized && SelectNativeNestedVmxMsrs(raw, unavailable, generation, cpu, false) == &raw &&
        SelectNativeNestedVmxMsrs(raw, unavailable, generation, cpu, true) == nullptr &&
        SelectNativeNestedVmxMsrs(raw, profile, generation + 1, cpu, true) == nullptr);
    Check(state, "all CPU capability banks must agree before a global hardware profile is published",
        initialized && AreNativeNestedProfilesEqual(profile, same));
    same.values[0x485 - kNativeVmxMsrFirst] ^= 1ULL << 5;
    Check(state, "a per-CPU VMX MSR difference prevents publishing a falsely uniform hardware profile",
        initialized && !AreNativeNestedProfilesEqual(profile, same));
}

void CheckHardwareRootProfile(TestState& state) {
    NativeVmcsImage source{};
    for (const auto field : native_vmcs_state_detail::kCoreFields) source.Put(field, 0);
    source.Put(kVmcsFieldPrimaryControls, (1U << 28) | (1U << 31));
    source.Put(kVmcsFieldSecondaryControls, 0);
    source.Put(kVmcsFieldEntryControls, (1U << 2) | (1U << 9) | (1U << 14) | (1U << 15));
    source.Put(kVmcsFieldExitControls, (1U << 2) | (1U << 9) | (0xFU << 18));
    source.Put(kVmcsFieldGuestVmcsLinkPointer, ~u64{0});
    source.Put(kVmcsFieldMsrBitmap, 0xC000);
    source.Put(kVmcsFieldVmentryIntrInfo, 0x80000B0D);
    VmxCapabilitySample caps{};
    caps.pin_controls.allowed_one = caps.primary_controls.allowed_one = caps.secondary_controls.allowed_one = 0xFFFFFFFFU;
    caps.entry_controls.allowed_one = 0xFFFFFFFFU & ~(1U << 20);
    caps.exit_controls.allowed_one = 0xFFFFFFFFU;
    NativeVmcs02Input input{&caps, nullptr, nullptr, 0xD000, 48, 0, true};
    NativeVmcs02Plan plan{};
    const auto built = BuildNativeNestedRootPlan(source, input, plan);
    u64 event = ~u64{0}, source_event = 0;
    source.Get(kVmcsFieldVmentryIntrInfo, source_event);
    Check(state, "hardware resource admission reuses the actual VMCS02 builder without consuming a pending root event",
        built == NativeVmcs02Status::Success && plan.image.Get(kVmcsFieldVmentryIntrInfo, event) && event == 0 &&
        source_event == 0x80000B0D);
    source.Put(kVmcsFieldSecondaryControls, 1U << 1);
    Check(state, "a root EPT translation prevents direct EPT12 hardware admission",
        BuildNativeNestedRootPlan(source, input, plan) == NativeVmcs02Status::UnsupportedControl &&
        plan.failure_field == kVmcsFieldSecondaryControls);
    source.Put(kVmcsFieldSecondaryControls, 0);
    source.Put(kVmcsFieldPrimaryControls, (1U << 28) | (1U << 31) | (1U << 3));
    source.Put(kVmcsFieldTscOffset, 1);
    Check(state, "a nonidentity root clock prevents direct nested hardware admission",
        BuildNativeNestedRootPlan(source, input, plan) == NativeVmcs02Status::UnsupportedControl);
}

void CheckHardwareGrant(TestState& state) {
    Fixture fixture(false, 0, true);
    auto profile = BuildTestNativeVmxMsrBank();
    const u64 generation = profile.capabilities.generation;
    NativeNestedEngineBinding binding{};
    binding.coordinator = &fixture.owner;
    binding.model = &fixture.model.cpu;
    binding.owner = fixture.input.owner_cookie;
    binding.frame = 0xFFFF800000010000ULL;
    binding.vmcs01 = fixture.input.vmcs01;
    binding.vmcs02 = fixture.input.vmcs02;
    binding.generation = generation;
    binding.epoch = fixture.owner.epoch;
    binding.cpu = fixture.owner.logical_index;
    binding.ready = true;
    const auto granted = [&](u64 grant_generation, u64 sequence) {
        return IsNativeNestedPreparedGrant(binding, profile, fixture.input.owner_cookie,
            grant_generation, sequence, fixture.owner, fixture.ticket);
    };
    Check(state, "an owned prepared hardware entry can drain after global publication is withdrawn",
        fixture.ready && !IsNativeNestedEngineLive(binding, profile, binding.owner, 0) &&
        granted(generation, fixture.ticket.sequence));
    Check(state, "publication withdrawal cannot be bypassed with a missing stale or foreign prepared grant",
        fixture.ready && !granted(0, fixture.ticket.sequence) && !granted(generation + 1, fixture.ticket.sequence) &&
        !granted(generation, 0) && !granted(generation, fixture.ticket.sequence + 1));
    const bool completed = CompleteNestedEntry(fixture.owner, fixture.ticket, NestedEntryCompletion::Cancelled);
    Check(state, "a consumed hardware grant cannot authorize another entry or keep a completed ticket live",
        fixture.ready && completed && !granted(generation, fixture.ticket.sequence));
    binding.ready = false;
    Check(state, "an unbound hardware engine never accepts an otherwise matching grant",
        !granted(generation, fixture.ticket.sequence));
}

}  // namespace

void RunNativeEntryStartContract(const fs::path& root, TestState& state) {
    CheckHardwareBinding(state);
    CheckHardwareRootProfile(state);
    CheckHardwareGrant(state);
    CheckCommit(state); CheckRejected(state); CheckFailures(state);
    const auto startup = ReadText(root / "src/include/vmm_internal.h", state);
    const auto window = ReadText(root / "src/vmx/native_physical_window.cpp", state);
    const auto probe = ReadText(root / "src/vmx/native_l2_probe.cpp", state);
    Check(state, "startup preparation derives lifecycle CPU owner and exit count before the shared boundary policy",
        ContainsInOrder(startup, {"bool CanPrepareNativeStartupOnCpu(", "kHvLifecycleStarting",
            "CurrentProcessorIndex() == cpu", "knhv::IsNativeStartupPreparationBoundary(",
            "vcpu.VmExitCount", "vcpu.State"}));
    Check(state, "owned window preparation retains its one shot claim after the retryable startup boundary",
        ContainsInOrder(window, {"void RunNativeHostMemoryAfterFirstExit(", "CanPrepareNativeStartupOnCpu(",
            "InterlockedCompareExchange(&window.probe_status, 1, 0)", "ExerciseWindow(window)"}));
    Check(state, "fixed hardware probe defers busy NMI or event state before claiming its one shot status",
        ContainsInOrder(probe, {"void RunNativeL2ProbeAfterFirstExit(", "CanPrepareNativeStartupOnCpu(",
            "CanReleaseNativeNestedEntry(vcpu)", "ClassifyNativeStartupProbeBoundary(",
            "NativeStartupProbeBoundary::Deferred", "NativeStartupProbeBoundary::ReadFailed",
            "InterlockedCompareExchange(&vcpu.NativeL2ProbeStatus, 1, 0)", "ExecuteProbe(vcpu, cpu)"}));
    const auto publication = ReadText(root / "src/vmx/native_nested_runtime.cpp", state);
    Check(state, "generic engine rechecks the owned CPUID boundary before validating complete resources",
        ContainsInOrder(publication, {"void PrepareNativeNestedHardwareAfterFirstExit(",
            "hardware_binding.ready", "CanPrepareNativeStartupOnCpu(vcpu, cpu, vcpu.LastExitReasonRaw)", "BuildEngineSource(",
            "knhv::BindNativeNestedEngine(", "BindHardwareAdmission(", "hardware_binding.ready = true"}));
    Check(state, "hardware publication summarizes projected samples after complete raw and whole bank checks",
        ContainsInOrder(publication, {"bool PublishNativeNestedHardwareRuntime()",
            "knhv::IsVmxCapabilityMatrixValid(&g_NestedCapabilityMatrix)",
            "knhv::AreNativeNestedProfilesEqual(",
            "if (!BuildProjectedHardwareRuntimeProfile(expected, candidate)",
            "knhv::NestedRuntimeState::ExecutableCandidate", "g_NestedRuntimeProfile = candidate"}) &&
        ContainsInOrder(publication, {"bool BuildProjectedHardwareRuntimeProfile(",
            "ExAllocatePool2(", "virtual_vmx_msrs.capabilities",
            "knhv::BuildNativeNestedProjectedRuntimeProfile(", "ExFreePoolWithTag(samples, TAG_HV00)"}));
    NestedResult allowed{};
    allowed.status = HvStatus::Success;
    allowed.action = NestedAction::EnterL2;
    auto refused = allowed;
    refused.action = NestedAction::VirtualUnsupported;
    Check(state, "only refused entry instructions contribute to the native blocked counter",
        !ShouldCountNativeEntryBlocked(VmxOpcode::Vmlaunch, allowed) &&
            !ShouldCountNativeEntryBlocked(VmxOpcode::Vmresume, allowed) &&
            !ShouldCountNativeEntryBlocked(VmxOpcode::Vmread, refused) &&
            ShouldCountNativeEntryBlocked(VmxOpcode::Vmlaunch, refused));
    const auto entry = ReadText(root / "src/vmx/native_nested_entry.cpp", state);
    Check(state, "Stage commits initial02 control before publishing continuation readiness",
        ContainsInOrder(entry, {"ArmPreparedNativeEntryMsrs02", "entry.runtime02 = entry.plan02.image",
            "CommitStagedNativeEntry02", "entry.continuation_valid = true"}));
    const auto bridge = ReadText(root / "src/vmx/nested_vmx_bridge.cpp", state);
    Check(state, "successful native Stage returns directly to the hardware tail without retiring or cancelling the L1 entry instruction",
        ContainsInOrder(bridge, {"StageNativeNestedVmcs02", "entry.plan_status == knhv::NativeVmcs02Status::Success",
            "RecordNestedResult(vcpu, decoded, result)", "return true", "RestoreNativeNestedVmcs01", "NestedEntryCompletion::Cancelled"}));
    const auto failure = ReadText(root / "src/vmx/vmx_diagnostics.cpp", state);
    Check(state, "the actual native failure handler captures physical evidence before quarantining instead of returning a fabricated L1 error",
        ContainsInOrder(failure, {"HandleNativeVmEntryFailure", "CaptureNativePhysicalEntryFailure", "NativePhysicalFailureStatus::Captured",
            "coordinator.quarantined = true", "HvCaptureFatalSnapshotPreVmxoff(context)"}));
    Check(state, "native launch failure marks the fatal boundary before the snapshot can read stale exit or guest fields",
        ContainsInOrder(failure, {"HandleNativeVmEntryFailure", "vcpu.LastVmResumeFlags = flags", "HvCaptureFatalSnapshotPreVmxoff(context)"}));
    Check(state, "successful native entry does not increment the blocked-entry counter",
        ContainsInOrder(bridge, {"ShouldCountNativeEntryBlocked", "InterlockedIncrement(&vcpu->NestedEntryBlockedCount)"}));
    const auto dispatch = ReadText(root / "src/vmx/vmx_exit.cpp", state);
    Check(state, "initial02 passes failure injection and final ownership validation then returns before01 probes",
        ContainsInOrder(dispatch, {"ShouldInjectFault(cpuId, HvFaultBeforeVmresume)", "entryControl->phase == knhv::NativeVmEntryPhase::Pending02",
            "ValidateNativeEntryStartTail", "return", "RunNativeHostMemoryAfterFirstExit"}));
}

}  // namespace knhv_tests
