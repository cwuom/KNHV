#include "native_launch_runtime_fixture/vmm_internal.h"
#include "native_nmi_drain_fixture.h"

#include <array>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <thread>
#include <cstdarg>
#include <cstdio>
#include <atomic>
#include <chrono>

namespace {
using LaunchPhase = knhv::NativeLaunchPhase;
struct ExpectedPark {};
constexpr u64 kEntry = 0xFFFF800000010008ULL;
constexpr u64 kFrame = kEntry - knhv::kNativeLaunchFrameBytes;
constexpr u64 kRootCr4 = CR4_VMXE | (1ULL << 5);
std::string scenario;
std::string diagnostic_output;
std::array<VcpuContext, 2> cpus;
std::array<TargetLaunchDpcWork, 2> work;
std::array<std::array<u32, 2>, 2> vmcs_regions{};
alignas(64) GuestContext context;
std::map<u64, u64> vmcs;
thread_local u32 local_cpu = 0;
thread_local int irql = DISPATCH_LEVEL;
int checks = 0, failures = 0, api_calls = 0, api_returns = 0, aborts = 0;
int inner_calls = 0, retargets = 0, observations = 0, nmis = 0;
int source_validations = 0, source_releases = 0;
int vmcs_reads = 0;
int peer_drain_exits = 0;
bool peer_drain_local = true;
bool source_retained = true;
bool cet_hook = false, callback_returned_before_join = false;
std::atomic<bool> peer_expiring{false}, target_entered{false}, peer_paused{false};
bool PrebarrierFailure() { return scenario.rfind("prebarrier-", 0) == 0 || scenario == "stale-prebarrier"; }
bool CallerFailure() { return scenario == "caller-reject" || scenario == "stale-caller"; }
bool BindingFailure() { return scenario == "binding-reject" || scenario == "stale-binding"; }
bool DrainScenario() { return scenario.rfind("peer-drain-", 0) == 0 || scenario.rfind("prebarrier-drain-", 0) == 0; }
bool DrainFailure() { return scenario == "peer-drain-limit" || scenario == "peer-drain-timeout" || scenario == "peer-drain-diagnostics"; }
bool RetryRecovers() { return scenario == "peer-drain-recover" || scenario == "freeze-timeout-recover"; }
// the peer passes the pre-barrier query and is rejected for a non-NMI reason only inside its own IPI
bool TransientReject() { return scenario == "freeze-reject-transient"; }
bool TimeoutFailure() { return scenario == "freeze-timeout" || scenario == "freeze-timeout-window"; }
// a cancelled freeze is repeated until its retry limit, unless the peer can no longer drain or the window closed
int ExpectedBroadcasts() {
    if (scenario == "peer-drain-limit" || scenario == "peer-drain-timeout" || scenario == "freeze-timeout") return 4;
    return RetryRecovers() ? 2 : 1;
}
NativeNmiDrainFixture PeerNmi() {
    return {*NativeRootNmiControl(cpus[1]), *NativeNmiDeliveryState(cpus[1]),
        MakeNativeNmiBinding(cpus[1], 1, cpus[1].entry.sequence)};
}
void WaitFor(const std::atomic<bool>& flag) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!flag.load()) {
        if (std::chrono::steady_clock::now() >= deadline) throw std::runtime_error("fixture synchronization timed out");
        std::this_thread::yield();
    }
}
void Check(const char* name, bool good) {
    ++checks;
    if (!good) { ++failures; std::cout << "FAIL " << name << '\n'; }
}
void ObserveNmi() {
    const auto saved = context;
    auto& vcpu = cpus[0];
    const auto old_reason = vcpu.LastExitReasonRaw;
    vcpu.LastExitReasonRaw = 0;
    ++vcpu.VmExitCount;
    ++nmis;
    const bool accepted = ObserveFrozenNativeLaunchExit(vcpu, context, 0);
    vcpu.LastExitReasonRaw = old_reason;
    context = saved;
    if (!accepted) throw ExpectedPark{};
}
void ObserveHighExit(u32 reason) {
    const auto saved = context;
    auto& vcpu = cpus[0];
    const auto old_reason = vcpu.LastExitReasonRaw;
    const auto old_basic = vcpu.LastExitReasonBasic;
    const auto old_phase = vcpu.NativeLaunch.phase;
    const int old_irql = irql;
    irql = HIGH_LEVEL;
    vcpu.LastExitReasonRaw = vcpu.LastExitReasonBasic = reason;
    context.GuestRip = vcpu.NativeLaunch.source.cpuid + 0x1000;
    context.GuestRsp -= 0x80; context.Rbp -= 0x80;
    ++vcpu.VmExitCount;
    ++nmis;
    const bool accepted = ObserveFrozenNativeLaunchExit(vcpu, context, reason == VM_EXIT_REASON_CPUID ? 2U : 0U);
    Check("a HIGH_LEVEL handler exit preserves the startup receipt phase",
        accepted && vcpu.NativeLaunch.phase == old_phase);
    irql = old_irql;
    vcpu.LastExitReasonRaw = old_reason; vcpu.LastExitReasonBasic = old_basic;
    context = saved;
    if (!accepted) throw ExpectedPark{};
}
void SetExit() {
    auto& vcpu = cpus[0];
    const auto& source = vcpu.NativeLaunch.source;
    context = {};
    context.GuestRip = source.cpuid; context.GuestRsp = source.frame;
    context.Rbp = source.frame + 0x80; context.Rflags = source.flags & ~(1ULL << 16);
    context.Rax = knhv::kNativeLaunchCpuidLeaf; context.Rcx = 0;
    vcpu.VmExitCount = 1; vcpu.LastEventSnapshotValid = 1;
    vcpu.LastExitReasonRaw = vcpu.LastExitReasonBasic = VM_EXIT_REASON_CPUID;
    vcpu.LastExitInstructionLength = 2;
    vcpu.LastGuestRip = context.GuestRip; vcpu.LastGuestRsp = context.GuestRsp;
    vcpu.LastRflags = context.Rflags;
    vmcs = {{VM_EXIT_REASON, VM_EXIT_REASON_CPUID}, {VM_EXIT_INSTRUCTION_LEN, 2},
        {GUEST_RIP, context.GuestRip}, {GUEST_RSP, context.GuestRsp}, {GUEST_RFLAGS, context.Rflags},
        {GUEST_INTERRUPTIBILITY_INFO, 0}, {GUEST_ACTIVITY_STATE, 0},
        {GUEST_PENDING_DBG_EXCEPTIONS, 0}, {CONTROL_VM_ENTRY_INTR_INFO_FIELD, 0}};
    for (u32 index = 0; index < vcpu.NativeLaunchCurrent.root_count; ++index) {
        const auto& field = vcpu.NativeLaunchCurrent.root[index];
        vmcs[field.field] = field.field == HOST_RIP ? reinterpret_cast<u64>(HvVmExitEntryPoint) :
            field.field == HOST_RSP ? vcpu.HostStackTop : field.value;
    }
}
void Initialize() {
    g_ProcessorCount = scenario == "two-cpu" || DrainScenario() || scenario == "released-peer" || PrebarrierFailure() ||
        scenario == "timeout-claimed-race" || TimeoutFailure() || scenario == "freeze-timeout-recover" ||
        TransientReject() ? 2U : 1U;
    for (u32 cpu = 0; cpu < g_ProcessorCount; ++cpu) {
        auto& vcpu = cpus[cpu];
        vcpu.VmcsVirt = vmcs_regions[cpu].data(); vcpu.VmcsPhys = 0x2000 + 0x1000 * cpu;
        vcpu.HostStackTop = reinterpret_cast<u64>(&context) + VMEXIT_FRAME_SIZE;
        vcpu.HostStack = reinterpret_cast<void*>(reinterpret_cast<u64>(&context) - 0x4000);
        vcpu.VmxHostIdtBase = reinterpret_cast<u64>(&vcpu.first_exit) - knhv::kNativeFirstExitOffset;
        Check("first-exit source initializes before hardware entry", InitializeNativeFirstExitState(vcpu, cpu));
        vcpu.State = cpu == 0 ? VcpuVmxOn : VcpuUninitialized;
        vcpu.LaunchStage = cpu == 0 ? LaunchStageReady : LaunchStageNone;
        vcpu.LaunchCheckStage = LaunchCheckReady;
        vcpu.VmcsCurrent = cpu == 0 ? VmcsCurrentStateActive : VmcsCurrentStateNone;
        vcpu.NativeLaunchPrepared.ready = cpu == 0;
        (void)knhv::InitializeNativeVmEntryControl(vcpu.entry, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys);
        new (NativeRootNmiControl(vcpu)) knhv::NativeRootNmiControl{};
        new (NativeNmiDeliveryState(vcpu)) knhv::NativeNmiDelivery{};
        const auto nmi_binding = MakeNativeNmiBinding(vcpu, cpu, 0);
        Check("NMI capture owner initializes", knhv::InitializeNativeRootNmiControl(*NativeRootNmiControl(vcpu),
            nmi_binding.owner, nmi_binding.idt_base, cpu));
        Check("NMI delivery owner initializes", knhv::InitializeNativeNmiDelivery(*NativeNmiDeliveryState(vcpu), nmi_binding));
        auto& task = work[cpu];
        task.ProcessorIndex = cpu; task.Target.Number = static_cast<BYTE>(cpu);
        task.Generation = 1; task.State = TargetWorkExecuting; task.DpcQueued = 1;
        task.ObservedIrql = DISPATCH_LEVEL; task.ObservedProcessorTag = static_cast<LONG>(cpu);
    }
    if (scenario == "two-cpu" || DrainScenario() || TransientReject()) {
        cpus[1].State = VcpuLaunched; cpus[1].LaunchStage = LaunchStageGuestActive;
        cpus[1].VmcsCurrent = VmcsCurrentStateActive;
    }
    if (DrainScenario()) {
        auto nmi = PeerNmi();
        Check("guest NMI window capabilities were sealed before launch", nmi.Seal());
        if (scenario != "peer-drain-late" && scenario != "peer-drain-window") nmi.capture.pending = 1;
        if (scenario == "peer-drain-window") nmi.delivery.window_armed = 1;
        if (scenario != "peer-drain-pending" && scenario != "peer-drain-late" &&
            scenario != "peer-drain-window" && scenario != "peer-drain-limit" && scenario != "peer-drain-timeout" &&
            scenario != "peer-drain-recover")
            Check("real prepare publishes a pending NMI attempt", nmi.Prepare() == knhv::NativeNmiDeliveryResult::Armed);
        if (scenario == "peer-drain-retry") {
            nmi.entry = 0; nmi.vectoring = 0x80000202;
            Check("real vectoring observation requests retry", knhv::ObserveNativeNmiDelivery(
                nmi, nmi.delivery, nmi.binding, 10) == knhv::NativeNmiDeliveryResult::Retry);
        }
        if (scenario == "prebarrier-drain-ticket") ++nmi.delivery.armed_attempt;
        if (scenario == "prebarrier-drain-owner") ++nmi.delivery.owner;
        if (scenario == "prebarrier-drain-failed") nmi.delivery.phase = knhv::NativeNmiDeliveryPhase::Failed;
        if (scenario == "prebarrier-drain-diagnostics") cpus[1].VmcsWriteFailed = 1;
    }
    if (scenario == "released-peer") { cpus[1].State = VcpuStopped; cpus[1].TeardownQuiesced = 1; }
    if (scenario == "prebarrier-reject") cpus[1].State = VcpuParked;
    if (scenario == "attempt-prepare-mode") g_XstateMode = 3;
    if (scenario == "prebarrier-diagnostics") cpus[1].VmcsWriteFailed = 1;
    if (scenario == "caller-reject") g_HvTargetActiveProcessor = 1;
    if (scenario == "binding-reject") work[0].Generation = 0;
}
}

VcpuContext* g_VcpuData = cpus.data();
u32 g_ProcessorCount = 1, g_LinearAddressBits = 48;
volatile LONG g_HvLifecycle = kHvLifecycleStarting, g_HvTargetActiveProcessor = 0, g_HvTargetWorkGeneration = 1;
TargetLaunchDpcWork* g_HvTargetLaunchDpcWork = work.data();
HostFaultRecord g_HvHostFaultRecord;
u8 g_XstateMode = 0;
bool g_XsavesEnabled = false;
u32 g_XsaveStateSize = 512;
u64 g_XsaveXcr0Mask = 0, g_XsavesMask = 0;

u64 FixtureReadCr4() { return kRootCr4; }
u64 FixtureReadCr3() { return 0x9000; }
u64 GetIdtBase() { return cpus[local_cpu].VmxHostIdtBase; }
u64 FixtureTicks() {
    if (scenario == "peer-drain-timeout" && local_cpu == 1 && peer_drain_exits != 0) return 100 + (1ULL << 30);
    if (TimeoutFailure() && irql == IPI_LEVEL) return 100 + (1ULL << 30);
    if (scenario == "freeze-timeout-recover" && irql == IPI_LEVEL && api_calls == 1) return 100 + (1ULL << 30);
    if (scenario == "freeze-timeout-window" && api_returns != 0) return 100 + (2ULL << 30);
    if (scenario == "timeout-claimed-race" && irql == IPI_LEVEL) {
        if (local_cpu == 0) WaitFor(peer_expiring);
        else {
            peer_expiring.store(true);
            WaitFor(target_entered);
            return 100 + (1ULL << 30);
        }
    }
    return 100;
}
void FixturePause() {
    if (scenario == "timeout-claimed-race" && local_cpu == 1 && target_entered.load()) peer_paused.store(true);
    std::this_thread::yield();
}
void FixtureCpuid(int registers[4], int leaf, int subleaf) {
    for (int i = 0; i < 4; ++i) registers[i] = 0;
    peer_drain_local = peer_drain_local && local_cpu == 1 && irql == IPI_LEVEL && leaf == 0 && subleaf == 0 && inner_calls == 0;
    ++peer_drain_exits;
    auto nmi = PeerNmi();
    nmi.primary = nmi.delivery.window_armed != 0 ? knhv::kNativeRootNmiWindow : 0;
    if (scenario == "peer-drain-limit" || scenario == "peer-drain-timeout" ||
        (scenario == "peer-drain-recover" && api_calls == 1)) nmi.blocking = 1;
    (void)nmi.Exit();
    if (scenario == "peer-drain-diagnostics") cpus[1].VmcsWriteFailed = 1;
}
void* FixtureReturnAddress() { return reinterpret_cast<void*>(kEntry); }
void FixtureDisable() { throw ExpectedPark{}; }
u32 CurrentProcessorIndex() { return local_cpu; }
int KeGetCurrentIrql() { return irql; }
USHORT KeQueryActiveGroupCount() { return 1; }
ULONG KeQueryActiveProcessorCountEx(USHORT) { return g_ProcessorCount; }
ULONG_PTR KeQueryGroupAffinity(USHORT) { return (1ULL << g_ProcessorCount) - 1; }
void KeGetCurrentProcessorNumberEx(PROCESSOR_NUMBER* p) { *p = {}; p->Number = static_cast<BYTE>(local_cpu); }
ULONG KeGetProcessorIndexFromNumber(const PROCESSOR_NUMBER* p) { return p->Number; }
ULONG_PTR KeIpiGenericCall(ULONG_PTR (*callback)(ULONG_PTR), ULONG_PTR epoch) {
    ++api_calls;
    if (scenario == "peer-drain-late") NativeRootNmiControl(cpus[1])->pending = 1;
    const int previous_irql = irql;
    irql = IPI_LEVEL;
    std::thread peer;
    if (g_ProcessorCount == 2) peer = std::thread([=] { local_cpu = 1; irql = IPI_LEVEL; (void)callback(epoch); });
    try { (void)callback(epoch); }
    catch (...) { if (peer.joinable()) peer.join(); throw; }
    if (peer.joinable()) peer.join();
    Check("actual callback has returned before the API reports join",
        cpus[0].NativeLaunch.phase == LaunchPhase::GuestReturned ||
        cpus[0].NativeLaunch.phase == LaunchPhase::NativeReturned || cpus[0].NativeLaunch.phase == LaunchPhase::Rejected ||
        ((TimeoutFailure() || DrainFailure() || TransientReject() || (RetryRecovers() && api_calls == 1)) &&
            cpus[0].NativeLaunch.phase == LaunchPhase::Bound));
    callback_returned_before_join = true;
    ++api_returns; irql = previous_irql;
    return 0;
}
void IoGetStackLimits(ULONG_PTR* low, ULONG_PTR* high) { *low = kEntry - 0x10000; *high = kEntry + 0x1000; }
ULONG_PTR IoGetRemainingStackSize() { return scenario == "stack-budget" ? 0x1000 : 0x10000; }
bool IsNativeProcessorReleased(VcpuContext& vcpu) {
    return vcpu.VmcsCurrent == VmcsCurrentStateNone &&
        (vcpu.State == VcpuUninitialized || vcpu.State == VcpuFailed ||
        (vcpu.State == VcpuStopped && vcpu.TeardownQuiesced == 1));
}
bool CanReleaseNativeNestedEntry(const VcpuContext& vcpu) {
    if (&vcpu == &cpus[1] && DrainScenario()) {
        const auto nmi = PeerNmi();
        return knhv::CanReleaseNativeRootNmiControl(nmi.capture, nmi.binding.owner, nmi.binding.idt_base, 1) &&
            knhv::CanReleaseNativeNmiDelivery(nmi.delivery, nmi.binding);
    }
    return scenario != "prebarrier-nested" || &vcpu != &cpus[1];
}
const char* NativeNestedReleaseFailure(const VcpuContext& vcpu) {
    return CanReleaseNativeNestedEntry(vcpu) ? nullptr : "nmi-delivery";
}
bool CanReleaseNativeL2Probe(const VcpuContext& vcpu) {
    if (TransientReject() && &vcpu == &cpus[1]) return local_cpu != 1 || irql != IPI_LEVEL;
    return (scenario != "prebarrier-l2" && scenario != "prebarrier-drain-l2") || &vcpu != &cpus[1];
}
bool CanDrainNativeLaunchPeerNmi(const VcpuContext& vcpu, u32 cpu) {
    const bool needs_drain = DrainScenario() && cpu == 1 && &vcpu == &cpus[1] &&
        knhv::NeedsNativeNmiDrain(*NativeRootNmiControl(vcpu), *NativeNmiDeliveryState(vcpu),
            MakeNativeNmiBinding(vcpu, cpu, vcpu.entry.sequence));
    if (needs_drain && scenario == "peer-drain-observed" && local_cpu == 1 && irql == IPI_LEVEL) {
        auto nmi = PeerNmi();
        (void)nmi.Exit();
    }
    return needs_drain;
}
bool ArmNativeLaunchRecovery(VcpuContext&, const knhv::NativeLaunchFrameSource&) { return scenario != "recovery-fail"; }
bool BeginNativeLaunchRecovery(VcpuContext&) { return false; }
bool ValidateFrozenNativeLaunchSource(VcpuContext& vcpu, knhv::NativeLaunchStackGuard& guard) {
    ++source_validations;
    Check("source mapping checks run on the claimed physical target",
        local_cpu == 0 && irql == IPI_LEVEL && MatchesFrozenNativeLaunch(0, guard.epoch) &&
        vcpu.NativeLaunch.phase == LaunchPhase::Bound);
    if (scenario == "source-guard-outside") guard.high = kEntry - 1;
    if (scenario == "source-guard-epoch") ++guard.epoch;
    if (scenario == "source-guard-budget") guard.required_bytes = knhv::kNativeLaunchMinimumStack;
    if (scenario == "source-reject") vcpu.NativeLaunchSource.failure = knhv::NativeLaunchSourceFailure::Walk;
    return scenario != "source-reject";
}
bool CanReleaseNativeLaunchSource(const VcpuContext& vcpu) {
    return !NativeLaunchFreezeHeld() &&
        (vcpu.NativeLaunch.phase == LaunchPhase::Idle || vcpu.NativeLaunch.phase == LaunchPhase::Joined ||
         vcpu.NativeLaunch.phase == LaunchPhase::Cancelled);
}
bool ReleaseNativeLaunchSource(VcpuContext& vcpu) {
    ++source_releases;
    Check("source mappings release only after real API join or no broadcast",
        local_cpu == 0 && irql == DISPATCH_LEVEL && CanReleaseNativeLaunchSource(vcpu) &&
        api_returns == api_calls);
    Check("source aliases are not released under a published assembly guard",
        g_HvNativeLaunchStackGuard.epoch == 0);
    if (scenario == "source-release-fail") return false;
    source_retained = false;
    vcpu.NativeLaunchSource = {};
    return true;
}
void FixturePassivePrint(const char* format, ...) {
    Check("diagnostics print only at passive IRQL", irql == 0);
    char buffer[1024]{};
    va_list args;
    va_start(args, format);
    (void)vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    diagnostic_output += buffer;
}
u64 HvVmPtrSt(u64* current) {
    Check("VMX pointer operations only run on the physical target", local_cpu == 0);
    *current = cpus[0].VmcsPhys; return 0;
}
bool VmReadChecked(u64 field, u64* value) {
    ++vmcs_reads;
    Check("VMCS reads only run on the target", local_cpu == 0);
    const auto it = vmcs.find(field);
    if (scenario == "first-root-read" && field == knhv::kVmcsFieldPrimaryControls) return false;
    if (it == vmcs.end()) return false;
    *value = it->second; return true;
}
void WriteHvTrace(VcpuContext*, u32, u32, u64, u64) {}
bool RetargetFrozenNativeLaunchState(VcpuContext& vcpu, u64 epoch, void*, void*) {
    ++retargets;
    Check("retarget has an actual claimed startup epoch", MatchesFrozenNativeLaunch(0, epoch));
    vcpu.NativeLaunchPlan.flags = 2 | (1ULL << 9) | (1ULL << 10) | (1ULL << 18);
    vcpu.NativeLaunchPlan.ready = scenario != "retarget-fail";
    vcpu.NativeLaunchCurrent.ready = scenario != "retarget-fail";
    vcpu.NativeLaunchCurrent.Set(knhv::NativeLaunchValue::Cr4, kRootCr4);
    vcpu.NativeLaunchCurrent.segments[1].selector = 0x10;
    vcpu.NativeLaunchCurrent.segments[2].selector = 0;
    vcpu.NativeLaunchCurrent.root_count = 6;
    auto* roots = vcpu.NativeLaunchCurrent.root;
    roots[0] = {knhv::kVmcsFieldHostRip, NativeInitialHostRip()};
    roots[1] = {knhv::kVmcsFieldHostRsp, NativeInitialHostRsp(vcpu)};
    roots[2] = {knhv::kVmcsFieldHostCr3, 0x9000};
    roots[3] = {knhv::kVmcsFieldHostCr4, kRootCr4};
    roots[4] = {knhv::kVmcsFieldPrimaryControls, 0x80000000};
    roots[5] = {knhv::kVmcsFieldEntryControls, 0x200};
    if (scenario == "first-arm-root") roots[0].value = 0;
    if (scenario == "attempt-prepare-stale" || scenario == "attempt-prepare-corrupt") {
        vcpu.NativeLaunchAttempt.capture.phase = static_cast<u64>(knhv::NativeLaunchAttemptPhase::Captured);
        vcpu.NativeLaunchAttempt.binding = vcpu.NativeLaunch.binding;
        if (scenario == "attempt-prepare-corrupt") {
            vcpu.NativeLaunchAttempt.binding.epoch = 0;
            vcpu.NativeLaunchAttempt.binding.attempt = 0;
        }
    }
    return scenario != "retarget-fail";
}
bool NativeCetBootstrapIsLive(const VcpuContext&) {
    if (scenario == "nmi-before-publication" && !cet_hook) { cet_hook = true; ObserveNmi(); }
    if (scenario == "nmi-high-before-publication" && !cet_hook) {
        cet_hook = true;
        ObserveHighExit(VM_EXIT_REASON_CPUID);
    }
    return true;
}
extern "C" void AbortHvLaunch(u64) {
    ++aborts;
    Check("abort is physical and executes once", local_cpu == 0 && cpus[0].State != VcpuFailed && cpus[0].State != VcpuLaunched);
    cpus[0].State = VcpuFailed; cpus[0].LaunchStage = LaunchStageAbort;
    cpus[0].VmcsCurrent = VmcsCurrentStateNone;
}
extern "C" void MarkCurrentVcpuRunning() {
    Check("the real return receipt precedes MarkRunning", cpus[0].NativeLaunch.phase == LaunchPhase::GuestReturned);
    if (scenario == "nmi-before-mark") ObserveNmi();
    if (scenario != "missing-mark") cpus[0].LaunchStage = LaunchStageGuestActive;
    if (scenario == "nmi-after-mark") ObserveNmi();
}
extern "C" ULONG_PTR EnablePreparedHvCallback(ULONG_PTR epoch) {
    ++inner_calls;
    if (scenario == "timeout-claimed-race") {
        target_entered.store(true);
        WaitFor(peer_paused);
    }
    Check("the inner call receives the published stack guard", g_HvNativeLaunchStackGuard.epoch == epoch);
    const int saved_irql = irql;
    irql = 0;
    PrintNativeLaunchFailureDiagnostics(0);
    Check("an owned freeze cannot print a partial diagnostic record", diagnostic_output.empty());
    irql = saved_irql;
    if (scenario == "frame-reject") return 0;
    const auto prepared = PrepareFrozenHvCallback(epoch, reinterpret_cast<void*>(kFrame), reinterpret_cast<void*>(GuestStartThunk));
    if (!prepared) return 0;
    Check("preparation returns the actual full-width capture pointer",
        static_cast<u64>(prepared) == reinterpret_cast<u64>(&cpus[0].NativeLaunchAttempt.capture));
    if (scenario == "early-abort") { AbortHvLaunch(0); return 0; }
    auto& capture = cpus[0].NativeLaunchAttempt.capture;
    if (scenario != "attempt-missing") {
        capture.phase = static_cast<u64>(knhv::NativeLaunchAttemptPhase::Captured);
        capture.near_rsp = kFrame - 0x28;
        capture.far_rsp = capture.near_rsp - 0x200;
        capture.far_return = reinterpret_cast<u64>(HvNativeLaunchFarReturn);
        capture.cs = 0x10; capture.ss = 0; capture.rflags = 2;
        capture.post_rsp = capture.far_rsp + 0x10;
        capture.rbp = kFrame + 0x80;
    }
    if (scenario == "attempt-epoch") ++capture.epoch;
    if (scenario == "attempt-frame") capture.far_rsp += 8;
    if (scenario == "attempt-selector") cpus[0].NativeLaunchAttempt.image[knhv::kNativeLaunchAttemptXssOffset] = 1;
    if (scenario == "attempt-format") capture.mode = 2;
    cpus[0].State = VcpuLaunched; cpus[0].LaunchStage = LaunchStageHandoff;
    SetExit();
    auto& first = cpus[0].first_exit;
    if (scenario.rfind("first-late-", 0) == 0) {
        first.state = 6 | (scenario == "first-late-nmi" ? 1ULL << 32 : 0);
        first.raw = scenario == "first-late-34" ? 0x80000022 : scenario == "first-late-41" ? 0x80000029 : 0x80000021;
        first.valid = 3; first.qualification = 9; first.host_ready = 1;
        if (scenario == "first-late-epoch") ++first.epoch;
        cpus[0].LastExitReasonRaw = 0;
        vmcs_reads = 0;
        HandleNativeLaunchFirstFailure(reinterpret_cast<u64>(&cpus[0]) + (scenario == "first-late-owner" ? 8 : 0),
            &context, &first);
        const bool accepted = scenario == "first-late-33" || scenario == "first-late-34" || scenario == "first-late-nmi";
        Check("late diagnostics require the exact authorized attempt", cpus[0].LastExitReasonRaw == (accepted ? first.raw : 0));
        Check("late dispatch never reads candidate guest VMCS state", vmcs_reads == 0);
        Check("late source remains owned for recovery", source_retained && cpus[0].NativeLaunch.phase == LaunchPhase::Armed &&
            !cpus[0].NativeFirstExitCanonical.ready && !CanReleaseNativeFirstExitState(cpus[0]));
        cpus[0].State = VcpuFailed; cpus[0].VmcsCurrent = VmcsCurrentStateNone;
        Check("software release alone cannot retire a late source", !CanReleaseNativeFirstExitState(cpus[0]));
        cpus[0].State = VcpuLaunched; cpus[0].VmcsCurrent = VmcsCurrentStateActive;
        throw ExpectedPark{};
    }
    if (scenario != "first-missing") {
        first.state = 3; first.raw = VM_EXIT_REASON_CPUID; first.valid = 1;
        first.canonical_fields = 3; first.normal_receipt = first.initial_revision;
    }
    if (scenario == "first-phase") first.state = 1;
    if (scenario == "first-write-rip") first.canonical_fields = 2;
    if (scenario == "first-write-rsp") first.canonical_fields = 1;
    if (scenario == "first-epoch") ++first.epoch;
    if (scenario == "first-sequence") ++first.sequence;
    if (scenario == "first-live-rip") ++vmcs[HOST_RIP];
    if (scenario == "first-live-rsp") vmcs[HOST_RSP] -= 8;
    if (scenario == "first-root-field") ++vmcs[knhv::kVmcsFieldPrimaryControls];
    if (scenario == "first-nmi-publish") first.state |= 1ULL << 32;
    if (scenario == "first-high-normal") {
        const u64 held = cpus[0].NativeLaunch.binding.epoch;
        irql = 13;
        Check("first-exit query rejects an unrelated IRQL", !MatchesFrozenNativeFirstExit(0, held));
        irql = 16;
        Check("first-exit query rejects an invalid IRQL", !MatchesFrozenNativeFirstExit(0, held));
        irql = HIGH_LEVEL;
        Check("strict IPI authorization still rejects HIGH_LEVEL", !MatchesFrozenNativeLaunch(0, held) &&
            !ValidateFrozenNativeLaunchAttempt(cpus[0]));
        Check("first-exit query accepts the actual nested NMI owner", MatchesFrozenNativeFirstExit(0, held));
        Check("first-exit query rejects another CPU or epoch", !MatchesFrozenNativeFirstExit(1, held) &&
            !MatchesFrozenNativeFirstExit(0, held + 1));
        ++work[0].Generation;
        Check("first-exit query rejects stale work even at HIGH_LEVEL", !MatchesFrozenNativeFirstExit(0, held));
        --work[0].Generation;
    }
    if (!PublishNativeFirstExitRoot(cpus[0], context)) throw ExpectedPark{};
    irql = IPI_LEVEL;
    Check("canonical publication retains the initial root source",
        cpus[0].NativeLaunchCurrent.root[0].value == NativeInitialHostRip() &&
        cpus[0].NativeLaunchCurrent.root[1].value == NativeInitialHostRsp(cpus[0]));
    if (scenario == "first-nmi-publish") Check("publication preserves sticky NMI ownership", (first.state >> 32) == 1);
    if (scenario == "first-canonical-stale") ++cpus[0].NativeFirstExitCanonical.binding.epoch;
    if (scenario == "first-cet-update") vmcs[knhv::kVmcsFieldEntryControls] |= 1ULL << 20;
    if (scenario == "nmi-before-receipt") ObserveNmi();
    if (scenario == "nmi-high-before-receipt") {
        ObserveHighExit(0);
        ObserveHighExit(VM_EXIT_REASON_CPUID);
    }
    if (scenario == "thunk-high-reject") {
        irql = HIGH_LEVEL;
        const bool accepted = ObserveFrozenNativeLaunchExit(cpus[0], context, 2);
        irql = IPI_LEVEL;
        Check("the designated thunk cannot authorize a receipt at HIGH_LEVEL", !accepted);
        if (!accepted) throw ExpectedPark{};
    }
    if (scenario == "bad-source") context.Rbp += 8;
    ++observations;
    if (!ObserveFrozenNativeLaunchExit(cpus[0], context, 2)) throw ExpectedPark{};
    context.GuestRip += 2; vmcs[GUEST_RIP] = context.GuestRip;
    if (scenario == "fatal-tail") context.HaltVm = 1;
    CompleteFrozenNativeLaunchExit(cpus[0], context);
    if (context.HaltVm != 0) throw ExpectedPark{};
    Check("the actual receipt consumer sealed resume readiness", cpus[0].NativeLaunch.phase == LaunchPhase::ResumeReady);
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    scenario = argv[1];
    const char* scenarios[]{"happy", "nmi-before-receipt", "nmi-before-publication",
        "nmi-before-mark", "nmi-after-mark", "bad-source", "fatal-tail", "missing-mark", "retarget-fail",
        "frame-reject", "early-abort", "stack-budget", "prebarrier-reject", "two-cpu", "released-peer",
        "nmi-high-before-receipt", "nmi-high-before-publication", "thunk-high-reject",
        "source-reject", "source-guard-outside", "source-release-fail", "source-guard-epoch", "source-guard-budget",
        "attempt-missing", "attempt-epoch", "attempt-frame", "attempt-selector", "attempt-format",
        "attempt-prepare-mode", "attempt-prepare-stale", "attempt-prepare-corrupt",
        "first-arm-root", "first-missing", "first-phase", "first-write-rip", "first-write-rsp",
        "first-epoch", "first-sequence", "first-live-rip", "first-live-rsp", "first-root-field",
        "first-root-read", "first-nmi-publish", "first-canonical-stale", "first-cet-update", "first-high-normal",
        "first-late-33", "first-late-34", "first-late-epoch", "first-late-41", "first-late-owner", "first-late-nmi",
        "prebarrier-nested", "prebarrier-l2", "prebarrier-diagnostics", "recovery-fail",
        "caller-reject", "binding-reject", "stale-prebarrier", "timeout-claimed-race", "freeze-timeout",
        "stale-caller", "stale-binding", "peer-drain-armed", "peer-drain-pending", "peer-drain-window",
        "peer-drain-retry", "peer-drain-late", "peer-drain-limit", "peer-drain-timeout", "peer-drain-diagnostics",
        "prebarrier-drain-ticket", "prebarrier-drain-owner", "prebarrier-drain-failed",
        "prebarrier-drain-l2", "prebarrier-drain-diagnostics", "peer-drain-observed",
        "peer-drain-recover", "freeze-timeout-recover", "freeze-timeout-window", "freeze-reject-transient"};
    bool recognized = false;
    for (const auto* name : scenarios) recognized = recognized || scenario == name;
    if (!recognized) return 2;
    Initialize();
    if (scenario == "stale-prebarrier" || scenario == "stale-caller" || scenario == "stale-binding") {
        RunPreparedNativeLaunchFrozen();
        Check("the earlier attempt really completed its broadcast", api_calls == 1 && api_returns == 1);
        cpus[0].State = VcpuVmxOn; cpus[0].LaunchStage = LaunchStageReady;
        cpus[0].first_exit = {}; cpus[0].NativeFirstExitCanonical = {};
        Check("the next independent attempt initializes its first-exit owner", InitializeNativeFirstExitState(cpus[0], 0));
        if (scenario == "stale-prebarrier") cpus[1].State = VcpuParked;
        if (scenario == "stale-caller") g_HvTargetActiveProcessor = 1;
        ++work[0].Generation;
        if (scenario == "stale-binding") work[0].Generation = 0;
        api_calls = api_returns = source_releases = observations = 0;
        source_retained = true;
    }
    bool parked = false;
    try { RunPreparedNativeLaunchFrozen(); } catch (const ExpectedPark&) { parked = true; }
    if (DrainScenario()) {
        Check("only the peer issues drain exits before target launch", peer_drain_local);
        if (PrebarrierFailure()) Check("invalid drain admission prevents broadcast and exits", api_calls == 0 && peer_drain_exits == 0);
        else if (DrainFailure()) Check("failed drain never invokes the target", inner_calls == 0 &&
            retargets == 0 && source_validations == 0 &&
            peer_drain_exits == (scenario == "peer-drain-limit" ? 32 * ExpectedBroadcasts() : 1));
        else Check("the peer retires its real NMI receipt before target launch", CanReleaseNativeNestedEntry(cpus[1]) &&
            inner_calls == 1 && peer_drain_exits == ((scenario == "peer-drain-pending" || scenario == "peer-drain-retry" ||
                scenario == "peer-drain-late") ? 2 : scenario == "peer-drain-observed" ? 0 :
                scenario == "peer-drain-recover" ? 34 : 1));
    }
    const bool expect_park = scenario == "bad-source" || scenario == "fatal-tail" ||
        scenario == "missing-mark" || scenario == "thunk-high-reject" || scenario == "source-release-fail" ||
        (scenario.rfind("attempt-", 0) == 0 && scenario.rfind("attempt-prepare-", 0) != 0);
    const bool first_park = scenario.rfind("first-", 0) == 0 && scenario != "first-arm-root" &&
        scenario != "first-nmi-publish" && scenario != "first-cet-update" && scenario != "first-high-normal";
    const bool expected_park = expect_park || first_park;
    const bool native_failure = scenario == "retarget-fail" || scenario == "frame-reject" ||
        scenario == "early-abort" || scenario == "stack-budget" || PrebarrierFailure() ||
        scenario == "source-reject" || scenario == "source-guard-outside" ||
        scenario == "source-guard-epoch" || scenario == "source-guard-budget" ||
        scenario.rfind("attempt-prepare-", 0) == 0 || scenario == "first-arm-root" || scenario == "recovery-fail" ||
        CallerFailure() || BindingFailure() || TimeoutFailure() || DrainFailure() || TransientReject();
    Check("park outcome agrees with the requested fault", parked == expected_park);
    if (!parked) {
        const int saved_irql = irql;
        irql = HIGH_LEVEL;
        Check("a joined broadcast cannot authorize a first exit", !MatchesFrozenNativeFirstExit(0, cpus[0].NativeLaunch.binding.epoch));
        irql = saved_irql;
    }
    if (expected_park) {
        Check("unresolved source mappings stay retained", source_retained);
        if (scenario == "source-release-fail") {
            Check("a release failure retains resources after the real join", api_returns == ExpectedBroadcasts() &&
                source_releases == 1 && !NativeLaunchFreezeHeld() && cpus[0].State == VcpuParked);
        } else {
            Check("an unresolved operation retains the actual claim", NativeLaunchFreezeHeld());
            Check("park cannot fabricate API join or cleanup", api_returns == 0 && aborts == 0 && source_releases == 0);
            Check("park does not publish Joined", cpus[0].NativeLaunch.phase != LaunchPhase::Joined);
        }
    } else {
        Check("joined or unbroadcast completion releases source mappings once", source_releases == 1 && !source_retained);
        Check("normal completion releases the hold", !NativeLaunchFreezeHeld());
        Check("the stack guard is revoked", g_HvNativeLaunchStackGuard.epoch == 0);
        if (native_failure) {
            if (scenario.rfind("source-", 0) == 0)
                Check("source rejection prevents the inner frame and VMCS retarget", source_validations == 1 && inner_calls == 0 && retargets == 0);
            Check("native cleanup executes exactly once", aborts == 1 && IsNativeProcessorReleased(cpus[0]));
            Check("completed early cleanup can retire the first-exit control", CanReleaseNativeFirstExitState(cpus[0]));
            const bool before_binding = CallerFailure() || BindingFailure();
            Check("native failure stays distinct from guest success", before_binding ||
                cpus[0].NativeLaunch.result == knhv::NativeLaunchResult::NativeFailure);
            Check("only an actual broadcast return produces Joined",
                before_binding ? (cpus[0].NativeLaunch.phase == LaunchPhase::Idle || cpus[0].NativeLaunch.phase == LaunchPhase::Joined) && api_calls == 0 :
                PrebarrierFailure() ? cpus[0].NativeLaunch.phase == LaunchPhase::Cancelled && api_calls == 0 :
                cpus[0].NativeLaunch.phase == LaunchPhase::Joined && api_returns == ExpectedBroadcasts());
        } else {
            Check("guest success never calls Abort", aborts == 0);
            Check("actual receipt and API return produce guest Joined", observations == 1 &&
                api_returns == ExpectedBroadcasts() && api_calls == api_returns &&
                callback_returned_before_join && cpus[0].NativeLaunch.phase == LaunchPhase::Joined &&
                cpus[0].NativeLaunch.result == knhv::NativeLaunchResult::Guest);
            Check("the successful CPU is guest active", cpus[0].LaunchStage == LaunchStageGuestActive);
            Check("canonical admission survives API join and other CPU epochs", HasNativeFirstExitCanonicalRoot(cpus[0]));
            Check("published canonical state has no outstanding first-exit operation", CanReleaseNativeFirstExitState(cpus[0]));
            if (scenario.rfind("nmi-", 0) == 0) Check("the NMI injection really ran",
                nmis == (scenario == "nmi-high-before-receipt" ? 2 : 1));
        }
    }
    if (!parked) {
        irql = DISPATCH_LEVEL;
        PrintNativeLaunchFailureDiagnostics(0);
        Check("failure printing is suppressed above passive IRQL", diagnostic_output.empty());
        irql = 0;
        PrintNativeLaunchFailureDiagnostics(g_ProcessorCount);
        Check("failure printing rejects an unrelated CPU", diagnostic_output.empty());
        PrintNativeLaunchFailureDiagnostics(0);
        if (native_failure) {
            const char* expected_stage = PrebarrierFailure() ? "stage=prebarrier-eligibility" :
                DrainFailure() ? "stage=peer-nmi-drain" :
                CallerFailure() ? "stage=caller" :
                BindingFailure() ? "stage=binding" :
                TimeoutFailure() ? "stage=freeze-cancelled" :
                TransientReject() ? "stage=freeze-eligibility" :
                scenario == "recovery-fail" ? "stage=recovery" :
                scenario == "stack-budget" ? "stage=stack" :
                scenario.rfind("source-", 0) == 0 ? "stage=source" :
                scenario == "retarget-fail" ? "stage=retarget" :
                scenario.rfind("attempt-prepare-", 0) == 0 ? "stage=attempt" :
                scenario == "first-arm-root" ? "stage=first-exit" : "stage=inner-return";
            Check("the original rejected branch remains observable after cleanup",
                diagnostic_output.find(expected_stage) != std::string::npos);
            if (DrainFailure()) Check("failure preserves the final NMI snapshot and drain count",
                diagnostic_output.find("launch NMI:") != std::string::npos &&
                diagnostic_output.find(scenario == "peer-drain-limit" ?
                    "phase=0 pending=1 event=0 attempt=0 armed=0 window=1 drain=32" :
                    scenario == "peer-drain-timeout" ? "phase=0 pending=1 event=0 attempt=0 armed=0 window=1 drain=0" :
                    "phase=0 pending=0 event=1 attempt=1 armed=0 window=0 drain=1") != std::string::npos);
            if (DrainFailure()) Check("failed peer never publishes eligibility or a target receipt",
                diagnostic_output.find("eligible=0x1") != std::string::npos &&
                diagnostic_output.find("returned=0 succeeded=0") != std::string::npos);
            if (scenario == "source-reject") Check("source failure survives source record clearing",
                diagnostic_output.find("source_failure=9") != std::string::npos);
            if (PrebarrierFailure()) Check("the first rejecting peer is reported without a broadcast",
                diagnostic_output.find("rejected_cpu=1") != std::string::npos && api_calls == 0);
            if (scenario == "prebarrier-nested") Check("nested rejection is distinguishable from L2 rejection",
                diagnostic_output.find("eligibility=0x84") != std::string::npos);
            if (scenario == "prebarrier-nested") Check("the exact release predicate is retained",
                diagnostic_output.find("check=nmi-delivery") != std::string::npos);
            if (scenario == "prebarrier-l2") Check("L2 rejection retains successful nested admission",
                diagnostic_output.find("eligibility=0xA4") != std::string::npos);
            if (scenario == "prebarrier-diagnostics") Check("the failed diagnostics predicate is retained",
                diagnostic_output.find("diagnostics=0x10") != std::string::npos);
            if (scenario == "stale-prebarrier") Check("old freeze masks are tagged with their original epoch",
                diagnostic_output.find("epoch=0x2") != std::string::npos &&
                diagnostic_output.find("slots_epoch=0x1") != std::string::npos &&
                diagnostic_output.find("joined=0") != std::string::npos);
            if (scenario == "stale-caller" || scenario == "stale-binding")
                Check("an unbound rejection cannot report the previous attempt epoch",
                    diagnostic_output.find(" epoch=0x0\n") != std::string::npos);
        } else Check("successful launch has no failure diagnostics", diagnostic_output.empty());
        if (scenario == "timeout-claimed-race") Check("the peer actually expired after target claim",
            peer_expiring.load() && target_entered.load() && peer_paused.load());
        const std::string failure_output = diagnostic_output;
        diagnostic_output.clear();
        irql = DISPATCH_LEVEL;
        PrintNativeLaunchRetryDiagnostics(0);
        irql = 0;
        PrintNativeLaunchRetryDiagnostics(g_ProcessorCount);
        Check("retry printing is passive and bound to its own target", diagnostic_output.empty());
        PrintNativeLaunchRetryDiagnostics(0);
        const char* expected_retry =
            scenario == "peer-drain-recover" ? "retries=1 cause=peer-nmi-drain rejected_cpu=1 drain=32" :
            scenario == "peer-drain-limit" ? "retries=3 cause=peer-nmi-drain rejected_cpu=1 drain=32" :
            scenario == "peer-drain-timeout" ? "retries=3 cause=peer-nmi-drain rejected_cpu=1 drain=0" :
            scenario == "freeze-timeout-recover" ? "retries=1 cause=freeze-cancelled rejected_cpu=0 drain=0" :
            scenario == "freeze-timeout" ? "retries=3 cause=freeze-cancelled rejected_cpu=0 drain=0" : nullptr;
        Check("only a freeze cancelled before its claim is retried, and never beyond the limit or the window",
            api_calls <= ExpectedBroadcasts() && api_calls == api_returns && (expected_retry == nullptr ?
                diagnostic_output.empty() && api_calls <= 1 :
                api_calls == ExpectedBroadcasts() && diagnostic_output.find("launch retry: cpu=0 ") != std::string::npos &&
                diagnostic_output.find(expected_retry) != std::string::npos));
        if (ExpectedBroadcasts() > 1) Check("every repeated freeze runs under a later epoch of the same prepared attempt",
            cpus[0].NativeLaunch.binding.epoch == static_cast<u64>(ExpectedBroadcasts()) &&
            cpus[0].NativeLaunch.binding.attempt == 1 && inner_calls == (RetryRecovers() ? 1 : 0));
        diagnostic_output = failure_output;
    }
    std::cout << scenario << ": " << checks - failures << " passed, " << failures << " failed\n";
    return failures == 0 ? 0 : 1;
}
