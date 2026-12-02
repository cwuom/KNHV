// real WDK types and production queries keep fixture layout out of the release decision
#include "nested_vmx_internal.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "knhv_native_nested_release.h"
#include "knhv_native_stop_freeze.h"
#include "native_nmi_drain_fixture.h"

alignas(64) VcpuContext release_cpus[2]{};
VcpuContext* g_VcpuData = release_cpus;
u32 g_ProcessorCount = 2;
volatile LONG64 g_HvRootNmiCaptureFailures = 0;
volatile u8 g_CetVmcsEnabled = 0;
volatile u8 g_LinearAddressBits = 48;
volatile LONG g_HvLifecycle = kHvLifecycleStarting;
u64 g_GuestXssWriteMask = 0, g_HostXssMask = 0, g_DebugctlMask = 0;
volatile u64 g_XsaveXcr0Mask = 0, g_XsavesMask = 0;
volatile u8 g_XsavesEnabled = 0, g_XstateMode = 0;
extern "C" void HvNativeLaunchExitEntry() { __nop(); }
extern "C" void HvVmExitEntryPoint() { __nop(); __nop(); }
extern "C" __declspec(noreturn) void FixtureUnexpectedBoundary() {
    std::fputs("unexpected hardware or untested execution boundary\n", stderr);
    std::_Exit(97);
}
extern "C" { void (*g_FixtureUnexpectedDdi)() = FixtureUnexpectedBoundary; }

namespace {
alignas(64) u8 idts[2][knhv::kNativeHostIdtBytes]{};
alignas(64) u8 stacks[2][0x8000]{};
alignas(4096) u8 recovery_vmcs[2][4096]{};
knhv_native::EntryState entries[2]{};
knhv::NestedVcpu models[2]{};
unsigned checks = 0, failures = 0;
u32 current_cpu = 0;
bool hardware_enabled = false;
constexpr u64 kRootCr3 = 0x9000;
constexpr u64 kRootCr4 = CR4_VMXE | (1ULL << 5);
void Check(const char* name, bool good) {
    ++checks;
    if (!good) { ++failures; std::printf("FAIL %s\n", name); }
}
void CheckReason(const VcpuContext& vcpu, const char* root_expected, const char* nested_expected) {
    const auto same = [](const char* actual, const char* expected) {
        return actual == nullptr || expected == nullptr ? actual == expected : std::strcmp(actual, expected) == 0;
    };
    const char* root = NativeRootNmiReleaseFailure(vcpu);
    const char* nested = NativeNestedReleaseFailure(vcpu);
    Check("root release reason identifies the controlled fault", same(root, root_expected));
    Check("nested release reason preserves root precedence", same(nested, nested_expected));
    Check("root bool retains the expected admission", CanReleaseNativeRootNmi(vcpu) == (root_expected == nullptr));
    Check("nested bool retains the expected admission", CanReleaseNativeNestedEntry(vcpu) == (nested_expected == nullptr));
    if (!same(root, root_expected) || !same(nested, nested_expected)) {
        std::printf("reasons actual=%s/%s expected=%s/%s\n", root == nullptr ? "none" : root,
            nested == nullptr ? "none" : nested, root_expected == nullptr ? "none" : root_expected,
            nested_expected == nullptr ? "none" : nested_expected);
    }
}
void Print(const char* name, const VcpuContext& vcpu) {
    std::printf("%s root=%u recovery=%u first=%u ssp=%u execution=%u composite=%u\n", name,
        CanReleaseNativeRootNmi(vcpu), CanReleaseNativeLaunchRecovery(vcpu),
        CanReleaseNativeFirstExitState(vcpu), CanReleaseNativeSspBridge(vcpu),
        static_cast<u32>(ClassifyNativeNestedExecution(vcpu)), CanReleaseNativeNestedEntry(vcpu));
}
void Initialize(u32 cpu) {
    auto& vcpu = release_cpus[cpu];
    vcpu.VmxHostIdt = idts[cpu]; vcpu.VmxHostIdtBase = reinterpret_cast<u64>(idts[cpu]);
    vcpu.HostStack = stacks[cpu]; vcpu.HostStackTop = reinterpret_cast<u64>(stacks[cpu] + sizeof(stacks[cpu]));
    vcpu.VmcsPhys = 0x2000 + cpu * 0x1000;
    vcpu.NativeVmcs02Phys = 0x20000 + cpu * 0x1000;
    vcpu.NativeRecoveryVmcsPhys = 0x10000 + cpu * 0x1000; vcpu.NativeRecoveryVmcsVirt = recovery_vmcs[cpu];
    vcpu.NestedState = &models[cpu]; vcpu.NativeEntry = &entries[cpu]; vcpu.NestedCapabilitySample.logical_index = cpu;
    knhv::InitializeNestedVcpu(vcpu.NestedState, nullptr, nullptr);
    Check("real nested coordinator initializes before guest VMXON", knhv::BindNestedEntryCoordinator(entries[cpu].coordinator, models[cpu], 1, cpu));
    new (NativeEntryControl(vcpu)) knhv::NativeVmEntryControl{};
    new (NativeRootNmiControl(vcpu)) knhv::NativeRootNmiControl{};
    new (NativeNmiDeliveryState(vcpu)) knhv::NativeNmiDelivery{};
    new (NativeNmiKickState(vcpu)) knhv::NativeNmiKick{};
    new (NativeNmiInjectionState(vcpu)) knhv::NativeNmiInjection{};
    new (NativeNmiGuardState(vcpu)) knhv::NativeNmiGuard{};
    Check("entry control initializes", knhv::InitializeNativeVmEntryControl(*NativeEntryControl(vcpu), reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys));
    Check("root NMI initializes", knhv::InitializeNativeRootNmiControl(*NativeRootNmiControl(vcpu), reinterpret_cast<u64>(&vcpu), vcpu.VmxHostIdtBase, cpu));
    Check("NMI delivery initializes", knhv::InitializeNativeNmiDelivery(*NativeNmiDeliveryState(vcpu), MakeNativeNmiBinding(vcpu, cpu, 0)));
    Check("NMI kick initializes", knhv::InitializeNativeNmiKick(*NativeNmiKickState(vcpu), MakeNativeNmiKickBase(vcpu, cpu)));
    Check("NMI injection initializes", knhv::InitializeNativeNmiInjection(*NativeNmiInjectionState(vcpu), MakeNativeNmiKickBase(vcpu, cpu)));
    Check("NMI guard initializes", knhv::InitializeNativeNmiGuard(*NativeNmiGuardState(vcpu), MakeNativeNmiGuardBase(vcpu, cpu)));
    Check("SSP bridge initializes", InitializeNativeSspBridgeState(vcpu, cpu));
    Check("first exit initializes", InitializeNativeFirstExitState(vcpu, cpu));
    Check("recovery initializes", InitializeNativeLaunchRecovery(vcpu, cpu));
}
void Canonical(u32 cpu) {
    auto& vcpu = release_cpus[cpu];
    auto& first = *NativeFirstExitState(vcpu);
    const knhv::NativeLaunchBinding binding{reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys,
        vcpu.HostStackTop - VMEXIT_FRAME_SIZE, cpu + 1ULL, 1, cpu, 2, 1};
    constexpr u64 frame = 0xFFFF800000020000ULL, thunk = 0xFFFF800000040000ULL;
    const knhv::NativeLaunchFrameSource source{frame, thunk, thunk + 16, thunk + 18, 2, 0, 0, 48};
    current_cpu = cpu; hardware_enabled = true;
    vcpu.State = VcpuVmxOn; vcpu.VmcsCurrent = VmcsCurrentStateActive;
    Check("launch begins before the first-exit control is armed", knhv::BeginNativeLaunch(vcpu.NativeLaunch, binding, true));
    vcpu.NativeLaunch.stack = {binding.epoch, frame - 0x4000, frame + 0x4000, 0x2000};
    vcpu.NativeLaunchAttempt.capture.phase = static_cast<u64>(knhv::NativeLaunchAttemptPhase::Prepared);
    auto& current = vcpu.NativeLaunchCurrent;
    current.ready = true; current.root_count = 4;
    current.root[0] = {knhv::kVmcsFieldHostRip, NativeInitialHostRip()};
    current.root[1] = {knhv::kVmcsFieldHostRsp, binding.root_frame};
    current.root[2] = {knhv::kVmcsFieldHostCr3, kRootCr3};
    current.root[3] = {knhv::kVmcsFieldHostCr4, kRootCr4};
    Check("production first-exit arming accepts the prepared launch", ArmNativeFirstExit(vcpu, source));
    Check("launch arms the exact guest continuation", knhv::ArmNativeLaunch(vcpu.NativeLaunch, binding, source));
    vcpu.State = VcpuLaunched; vcpu.LaunchStage = LaunchStageHandoff;
    // the assembly receipt is the hardware boundary; C++ publishes the canonical root
    first.state = static_cast<u64>(knhv::NativeFirstExitPhase::NormalForwarded);
    first.raw = 10; first.valid = 1; first.canonical_fields = 3;
    first.normal_receipt = first.initial_revision;
    const auto& context = *reinterpret_cast<const GuestContext*>(binding.root_frame);
    Check("production first-exit publication validates its hardware receipt", PublishNativeFirstExitRoot(vcpu, context));
    const knhv::NativeLaunchExitSource exit{binding.root_frame, source.cpuid, source.frame, source.frame + 0x80,
        1, 0, 10, 2, knhv::kNativeLaunchCpuidLeaf, 0};
    Check("the actual first CPUID observation advances the launch receipt",
        knhv::ObserveNativeLaunchExit(vcpu.NativeLaunch, binding, exit) == knhv::NativeLaunchObservation::Observed);
    Check("the matching continuation becomes resumable", knhv::SealNativeLaunchResume(vcpu.NativeLaunch, binding, 1, source.continuation, true));
    Check("guest return records the returned continuation", knhv::CompleteNativeLaunchGuestReturn(vcpu.NativeLaunch, binding, true, true, true));
    vcpu.LaunchStage = LaunchStageGuestActive;
    Check("only broadcast join completes the launch", knhv::CompleteJoinedNativeLaunch(vcpu.NativeLaunch, binding, true));
    hardware_enabled = false;
    vcpu.NativeRecovery.prepared = true; vcpu.NativeRecovery.program.ready = true;
    NativeLaunchRecoveryState(vcpu)->state = static_cast<u64>(knhv::NativeLaunchRecoveryPhase::Committed);
}

void PeerEligibility(u32 cpu) {
    current_cpu = 1 - cpu;
    const auto& vcpu = release_cpus[cpu];
    const bool released = CanReleaseNativeNestedEntry(vcpu);
    const knhv::NativeLaunchCpuEligibility peer{false, false, false,
        vcpu.State == VcpuLaunched && vcpu.LaunchStage == LaunchStageGuestActive,
        vcpu.VmcsCurrent == VmcsCurrentStateActive, released, true};
    Check("the next CPU accepts the returned peer using real release queries", knhv::IsNativeLaunchCpuEligible(peer));
    Check("a returned peer remains a valid frozen stop participant", knhv::IsNativeStopFreezeCpuEligible(
        ClassifyNativeNestedExecution(vcpu) == knhv::NativeNestedReleaseDisposition::Released,
        false, vcpu.State == VcpuLaunched, vcpu.LaunchStage == LaunchStageGuestActive));
    Check("peer inspection preserves the durable first-exit receipt", HasNativeFirstExitCanonicalRoot(vcpu));
}

void RetainedOwners(u32 cpu) {
    auto& vcpu = release_cpus[cpu];
    auto& entry = *vcpu.NativeEntry;
    const auto owner = entry.coordinator;
    entry.coordinator.pending = true;
    CheckReason(vcpu, nullptr, "nested-invalid");
    Check("pending nested work cannot enter a stop freeze", !knhv::IsNativeStopFreezeCpuEligible(
        CanReleaseNativeNestedExecution(vcpu), false, true, true));
    entry.coordinator = owner;
    entry.entry_msr_binding.phase = knhv::NativeMsrBindingPhase::Armed;
    CheckReason(vcpu, nullptr, "nested-invalid");
    entry.entry_msr_binding = {};
    entry.coordinator.vcpu = nullptr;
    CheckReason(vcpu, nullptr, "nested-invalid");
    entry.coordinator = owner;
    CheckReason(vcpu, nullptr, nullptr);
    PeerEligibility(cpu);
}
void Reasons(u32 cpu) {
    auto& vcpu = release_cpus[cpu];
    CheckReason(vcpu, nullptr, nullptr);
    g_HvRootNmiCaptureFailures = 1;
    vcpu.NativeRecovery.active = true;
    CheckReason(vcpu, "nmi-capture", "nmi-capture");
    g_HvRootNmiCaptureFailures = 0;
    CheckReason(vcpu, "launch-recovery", "launch-recovery");
    vcpu.NativeRecovery.active = false;

    auto& first = *NativeFirstExitState(vcpu);
    auto& recovery = *NativeLaunchRecoveryState(vcpu);
    recovery.state = static_cast<u64>(knhv::NativeLaunchRecoveryPhase::Prepared);
    ++first.signature;
    CheckReason(vcpu, "first-exit", "first-exit");
    --first.signature;
    recovery.state = static_cast<u64>(knhv::NativeLaunchRecoveryPhase::Committed);

    auto& ssp = *NativeSspBridgeState(vcpu);
    ++ssp.signature;
    CheckReason(vcpu, "ssp-bridge", "ssp-bridge");
    --ssp.signature;
    auto& capture = *NativeRootNmiControl(vcpu);
    capture.pending = 1;
    CheckReason(vcpu, "nmi-capture-state", "nmi-capture-state");
    capture.pending = 0;
    auto& delivery = *NativeNmiDeliveryState(vcpu);
    delivery.phase = knhv::NativeNmiDeliveryPhase::Armed;
    CheckReason(vcpu, "nmi-delivery", "nmi-delivery");
    delivery.phase = knhv::NativeNmiDeliveryPhase::Idle;
    auto& kick = *NativeNmiKickState(vcpu);
    ++kick.signature;
    CheckReason(vcpu, "nmi-kick", "nmi-kick");
    --kick.signature;
    auto& injection = *NativeNmiInjectionState(vcpu);
    ++injection.signature;
    CheckReason(vcpu, "nmi-injection", "nmi-injection");
    --injection.signature;
    auto& guard = *NativeNmiGuardState(vcpu);
    guard.async_state = static_cast<u64>(knhv::NativeNmiGuardPhase::Armed);
    CheckReason(vcpu, "nmi-guard", "nmi-guard");
    guard.async_state = 0;

    auto& model = models[cpu];
    model.vmxon_active = model.vmxe_enabled = 1; model.vmxon_gpa = 0x4000;
    CheckReason(vcpu, nullptr, "nested-active");
    g_HvRootNmiCaptureFailures = 1;
    CheckReason(vcpu, "nmi-capture", "nmi-capture");
    g_HvRootNmiCaptureFailures = 0;
    model.vmxon_active = model.vmxe_enabled = 0; model.vmxon_gpa = 0;
    ++NativeEntryControl(vcpu)->signature;
    CheckReason(vcpu, nullptr, "nested-invalid");
    --NativeEntryControl(vcpu)->signature;
    CheckReason(vcpu, nullptr, nullptr);
}

void DrainState(u32 cpu, bool needs_drain, bool releasable) {
    const auto& vcpu = release_cpus[cpu];
    const auto capture = *NativeRootNmiControl(vcpu);
    const auto delivery = *NativeNmiDeliveryState(vcpu);
    const auto binding = MakeNativeNmiBinding(vcpu, cpu, NativeEntryControl(vcpu)->sequence);
    Check("core NMI drain classification follows the real delivery lifecycle",
        knhv::NeedsNativeNmiDrain(*NativeRootNmiControl(vcpu), *NativeNmiDeliveryState(vcpu), binding) == needs_drain);
    Check("production peer drain admission follows the real release owner", CanDrainNativeLaunchPeerNmi(vcpu, cpu) == needs_drain);
    Check("strict release never consumes a transient drain authorization", CanReleaseNativeNestedEntry(vcpu) == releasable);
    Check("drain and release queries never claim or acknowledge an event",
        std::memcmp(&capture, NativeRootNmiControl(vcpu), sizeof(capture)) == 0 &&
        std::memcmp(&delivery, NativeNmiDeliveryState(vcpu), sizeof(delivery)) == 0);
}

template<typename Field, typename Value>
void RejectDrainMutation(const char* name, u32 cpu, Field& field, Value invalid, bool core_drain = true) {
    const auto saved = field;
    field = invalid;
    const auto& vcpu = release_cpus[cpu];
    const auto capture = *NativeRootNmiControl(vcpu);
    const auto delivery = *NativeNmiDeliveryState(vcpu);
    const auto binding = MakeNativeNmiBinding(vcpu, cpu, NativeEntryControl(vcpu)->sequence);
    Check(name, !CanDrainNativeLaunchPeerNmi(vcpu, cpu) && !CanReleaseNativeNestedEntry(vcpu));
    Check("fault injection reaches the intended core or later gate",
        knhv::NeedsNativeNmiDrain(*NativeRootNmiControl(vcpu), *NativeNmiDeliveryState(vcpu), binding) == core_drain);
    Check("rejected drain preserves the capture and outstanding delivery ticket",
        std::memcmp(&capture, NativeRootNmiControl(vcpu), sizeof(capture)) == 0 &&
        std::memcmp(&delivery, NativeNmiDeliveryState(vcpu), sizeof(delivery)) == 0);
    field = saved;
}

void LaterDrainGates(u32 cpu) {
    auto& vcpu = release_cpus[cpu];
    auto& entry = *vcpu.NativeEntry;
    RejectDrainMutation("pending NMI cannot conceal global capture failure", cpu, g_HvRootNmiCaptureFailures, LONG64{1});
    RejectDrainMutation("pending NMI cannot conceal active launch recovery", cpu, vcpu.NativeRecovery.active, true);
    RejectDrainMutation("pending NMI cannot conceal invalid first exit", cpu, NativeFirstExitState(vcpu)->signature, u64{0});
    RejectDrainMutation("pending NMI cannot conceal invalid SSP bridge", cpu, NativeSspBridgeState(vcpu)->signature, u64{0});
    RejectDrainMutation("pending NMI cannot conceal an outstanding kick", cpu,
        NativeNmiKickState(vcpu)->phase, knhv::NativeNmiKickPhase::Armed);
    RejectDrainMutation("pending NMI cannot conceal an outstanding injection", cpu,
        NativeNmiInjectionState(vcpu)->phase, knhv::NativeNmiInjectionPhase::Armed);
    RejectDrainMutation("pending NMI cannot conceal an active return guard", cpu,
        NativeNmiGuardState(vcpu)->async_state, static_cast<u64>(knhv::NativeNmiGuardPhase::Armed));
    RejectDrainMutation("pending NMI cannot conceal retained VMX abort", cpu,
        entry.vmx_abort.status, knhv::NativeVmxAbortStatus::Prepared);
    RejectDrainMutation("pending NMI cannot conceal retained entry MSRs", cpu,
        entry.entry_msr_binding.phase, knhv::NativeMsrBindingPhase::Armed);
    RejectDrainMutation("pending NMI cannot conceal a prepared nested coordinator", cpu, entry.coordinator.pending, true);
    RejectDrainMutation("pending NMI cannot conceal a quarantined coordinator", cpu, entry.coordinator.quarantined, true);
    RejectDrainMutation("pending NMI cannot conceal a foreign coordinator", cpu,
        entry.coordinator.vcpu, &models[1 - cpu]);
    RejectDrainMutation("pending NMI cannot conceal a missing coordinator owner", cpu,
        entry.coordinator.vcpu, static_cast<knhv::NestedVcpu*>(nullptr));
    RejectDrainMutation("pending NMI cannot conceal a foreign coordinator CPU", cpu,
        entry.coordinator.logical_index, 1 - cpu);
    RejectDrainMutation("pending NMI cannot conceal retained continuation", cpu, entry.continuation_valid, true);
    RejectDrainMutation("pending NMI cannot conceal active operand memory", cpu, entry.memory.active, true);
    RejectDrainMutation("pending NMI cannot conceal active VMCS02", cpu, entry.vmcs02_active, true);
    RejectDrainMutation("pending NMI cannot conceal a physically launched L2", cpu, entry.physical_launched, true);
    RejectDrainMutation("pending NMI cannot conceal corrupt entry ownership", cpu, NativeEntryControl(vcpu)->owner, u64{0});
    auto& model = models[cpu];
    model.vmxe_enabled = 1; model.vmxon_gpa = 0x4000;
    RejectDrainMutation("pending NMI cannot conceal an active L1 VMX session", cpu, model.vmxon_active, knhv::u8{1});
    model.vmxe_enabled = 0; model.vmxon_gpa = 0;
}

void DrainIdentities(u32 cpu) {
    auto& vcpu = release_cpus[cpu];
    auto& capture = *NativeRootNmiControl(vcpu);
    auto& delivery = *NativeNmiDeliveryState(vcpu);
    Check("a peer cannot borrow another logical CPU drain authorization", !CanDrainNativeLaunchPeerNmi(vcpu, 1 - cpu));
    RejectDrainMutation("capture CPU must match the queried peer", cpu, capture.cpu, 1 - cpu, false);
    RejectDrainMutation("capture owner must match the queried peer", cpu, capture.owner, u64{0}, false);
    RejectDrainMutation("capture pending remains a one bit latch", cpu, capture.pending, u64{2}, false);
    RejectDrainMutation("delivery CPU must match the queried peer", cpu, delivery.cpu, 1 - cpu, false);
    RejectDrainMutation("delivery owner must match the queried peer", cpu, delivery.owner, u64{0}, false);
    RejectDrainMutation("delivery frame must match the root continuation", cpu, delivery.frame, delivery.frame + 64, false);
    RejectDrainMutation("delivery VMCS must match the root owner", cpu, delivery.vmcs01, u64{0x70000}, false);
    RejectDrainMutation("unsealed NMI window cannot authorize drain", cpu, delivery.window_ready, u64{0}, false);
    RejectDrainMutation("Failed delivery is terminal rather than drainable", cpu,
        delivery.phase, knhv::NativeNmiDeliveryPhase::Failed, false);
    RejectDrainMutation("event count cannot exceed delivery attempts", cpu, delivery.event_id, delivery.attempts + 1, false);
}

void DrainLifecycle(u32 cpu) {
    using Result = knhv::NativeNmiDeliveryResult;
    auto& vcpu = release_cpus[cpu];
    auto& capture = *NativeRootNmiControl(vcpu);
    auto& delivery = *NativeNmiDeliveryState(vcpu);
    auto& control = *NativeEntryControl(vcpu);
    NativeNmiDrainFixture fixture{capture, delivery, MakeNativeNmiBinding(vcpu, cpu, control.sequence)};
    Check("real NMI delivery seals root window capabilities", fixture.Seal());
    DrainState(cpu, false, true);
    ++capture.received; capture.pending = 1;
    DrainState(cpu, true, false);
    LaterDrainGates(cpu);
    DrainIdentities(cpu);
    Check("real Prepare claims the pending event and arms an entry attempt", fixture.Prepare() == Result::Armed);
    Check("armed delivery owns the event after capture claim", capture.pending == 0 && fixture.entry == 0x80000202U);
    DrainState(cpu, true, false);
    LaterDrainGates(cpu);
    RejectDrainMutation("Armed delivery requires the exact entry sequence", cpu, delivery.sequence, control.sequence + 1, false);
    RejectDrainMutation("Armed delivery requires the exact attempt ticket", cpu, delivery.armed_attempt, u64{0}, false);
    RejectDrainMutation("Armed delivery cannot use a ticket from an older attempt", cpu, delivery.attempts, delivery.attempts + 1, false);
    Check("real Observe acknowledges the hardware-consumed entry event", fixture.Exit() == Result::Delivered);
    DrainState(cpu, false, true);

    Check("a completed nested transition advances the root sequence",
        knhv::ArmNativeVmEntryControl(control, vcpu.NativeVmcs02Phys, vcpu.NativeVmcs02Phys, control.sequence + 1, false) &&
        knhv::RestoreNativeVmEntryControl(control, vcpu.VmcsPhys, control.sequence));
    fixture.binding = MakeNativeNmiBinding(vcpu, cpu, control.sequence);
    ++capture.received; capture.pending = 1;
    Check("idle historical delivery sequence differs from the new root sequence", delivery.sequence != control.sequence);
    DrainState(cpu, true, false);
    RejectDrainMutation("pending capture cannot start an exhausted delivery counter", cpu, delivery.attempts, ~u64{0}, false);
    Check("new pending event arms against the advanced root sequence", fixture.Prepare() == Result::Armed);
    fixture.entry = 0; fixture.vectoring = 0x80000202U;
    Check("real Observe retains an interrupted NMI delivery for retry",
        knhv::ObserveNativeNmiDelivery(fixture, delivery, fixture.binding, 10) == Result::Retry);
    DrainState(cpu, true, false);
    RejectDrainMutation("Retry delivery requires its original entry sequence", cpu, delivery.sequence, control.sequence + 1, false);
    const auto retry = delivery;
    delivery.attempts = delivery.armed_attempt = ~u64{0};
    Check("an exhausted Retry cannot authorize an impossible local drain", !CanDrainNativeLaunchPeerNmi(vcpu, cpu));
    delivery = retry;
    fixture.vectoring = 0;
    Check("real Prepare rearms an interrupted event without claiming another capture", fixture.Prepare() == Result::Armed && capture.pending == 0);
    Check("retried NMI returns to strict release only after Observe", fixture.Exit() == Result::Delivered);
    DrainState(cpu, false, true);

    ++capture.received; capture.pending = 1; fixture.blocking = 8;
    Check("blocked pending NMI arms the real NMI window", fixture.Prepare() == Result::Waiting && delivery.window_armed == 1);
    DrainState(cpu, true, false);
    fixture.blocking = 0;
    Check("delivery preparation claims the unblocked event before the window update",
        knhv::PrepareNativeNmiDelivery(fixture, delivery, fixture.binding) == Result::Armed);
    fixture.entry = 0;
    Check("Observe completes the event while window cleanup still remains",
        knhv::ObserveNativeNmiDelivery(fixture, delivery, fixture.binding, 10) == Result::Delivered && delivery.window_armed == 1);
    DrainState(cpu, true, false);
    Check("window cleanup finishes through the real Prepare path", fixture.Prepare() == Result::Idle && delivery.window_armed == 0);
    DrainState(cpu, false, true);
}
}

unsigned __int64 FixtureReadCr3() {
    if (!hardware_enabled) FixtureUnexpectedBoundary();
    return kRootCr3;
}
unsigned __int64 FixtureReadCr4() {
    if (!hardware_enabled) FixtureUnexpectedBoundary();
    return kRootCr4;
}
u32 CurrentProcessorIndex() { return current_cpu; }
KIRQL FixtureIrql() { return hardware_enabled ? IPI_LEVEL : PASSIVE_LEVEL; }
extern "C" { KIRQL (*__imp_KeGetCurrentIrql)() = FixtureIrql; }
u64 GetIdtBase() {
    if (!hardware_enabled) FixtureUnexpectedBoundary();
    return release_cpus[current_cpu].VmxHostIdtBase;
}
u64 HvVmPtrSt(u64* physical) {
    if (!hardware_enabled || physical == nullptr) FixtureUnexpectedBoundary();
    *physical = release_cpus[current_cpu].VmcsPhys;
    return 0;
}
u64 HvVmReadChecked(u64 field, u64* value) {
    if (!hardware_enabled || value == nullptr) FixtureUnexpectedBoundary();
    const auto& vcpu = release_cpus[current_cpu];
    if (field == VM_EXIT_REASON) { *value = 10; return 0; }
    if (field == HOST_RIP) { *value = reinterpret_cast<u64>(HvVmExitEntryPoint); return 0; }
    if (field == HOST_RSP) { *value = vcpu.HostStackTop; return 0; }
    if (field == HOST_CR3) { *value = kRootCr3; return 0; }
    if (field == HOST_CR4) { *value = kRootCr4; return 0; }
    FixtureUnexpectedBoundary();
}
bool MatchesFrozenNativeLaunch(u32 cpu, u64 epoch) {
    return hardware_enabled && cpu == current_cpu && epoch == release_cpus[cpu].NativeLaunch.binding.epoch;
}
bool MatchesFrozenNativeFirstExit(u32 cpu, u64 epoch) { return MatchesFrozenNativeLaunch(cpu, epoch); }
bool ValidateFrozenNativeLaunchAttemptAtFirstExit(const VcpuContext& vcpu) {
    return hardware_enabled && &vcpu == &release_cpus[current_cpu];
}
int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "--unexpected-boundary") == 0) HvFailVmcsClear();
    if (argc == 2 && std::strcmp(argv[1], "--unexpected-ddi") == 0)
        (void)ExAllocatePool2(POOL_FLAG_NON_PAGED, 64, TAG_HV00);
    if (argc != 1) return 2;
    Check("unallocated CPU releases", CanReleaseNativeNestedEntry(release_cpus[0]));
    CheckReason(release_cpus[0], nullptr, nullptr);
    for (u32 cpu = 0; cpu < 2; ++cpu) {
        Initialize(cpu); Print("initialized", release_cpus[cpu]);
        Check("initialized CPU without guest VMXON releases", CanReleaseNativeNestedEntry(release_cpus[cpu]));
        Canonical(cpu); Print("canonical", release_cpus[cpu]);
        Check("canonical receipt is accepted by the real production query", HasNativeFirstExitCanonicalRoot(release_cpus[cpu]));
        Check("launched CPU without guest VMXON releases", CanReleaseNativeNestedEntry(release_cpus[cpu]));
        PeerEligibility(cpu);
        RetainedOwners(cpu);
        auto* nmi = NativeRootNmiControl(release_cpus[cpu]);
        nmi->received = 1; nmi->pending = 1;
        Check("undelivered NMI prevents release", !CanReleaseNativeNestedEntry(release_cpus[cpu]));
        nmi->pending = 0;
        Check("delivered NMI does not prevent release", CanReleaseNativeNestedEntry(release_cpus[cpu]));
        ++NativeEntryControl(release_cpus[cpu])->signature;
        Check("corrupt entry ownership prevents release", !CanReleaseNativeNestedEntry(release_cpus[cpu]));
        --NativeEntryControl(release_cpus[cpu])->signature;
        Check("released ownership query accepts the other CPU object", CanReleaseNativeNestedEntry(release_cpus[1 - cpu]));
        Reasons(cpu);
        DrainLifecycle(cpu);
    }
    PeerEligibility(0);
    PeerEligibility(1);
    std::printf("%u passed, %u failed\n", checks - failures, failures);
    return failures == 0 ? 0 : 1;
}
