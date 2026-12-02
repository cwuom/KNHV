#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
// match the SDK diagnostic policy that the real WDK headers import
#include <warning.h>
#include "knhv_native_launch_commit.h"
#include "knhv_native_vm_entry.h"
#include "knhv_native_launch_attempt.h"
#include "knhv_native_launch_retarget.h"
#include "knhv_native_first_exit.h"
#include "knhv_native_launch_source.h"
#include "knhv_native_nmi_drain.h"

using knhv::u8;
using knhv::u32;
using knhv::u64;
#ifndef DISPATCH_LEVEL
#define DISPATCH_LEVEL 2
#endif
constexpr int IPI_LEVEL = 14;
static_assert(HIGH_LEVEL == 15);
constexpr u64 CR4_VMXE = 1ULL << 13, VMEXIT_FRAME_SIZE = 0x1180;
constexpr u64 VMX_LAUNCH_MARKER_FAILURE_MAGIC = 0xBAD1;
constexpr u64 VMX_LAUNCH_NOT_VMX_MAGIC = 0xBAD2;
constexpr LONG kHvLifecycleStarting = 1, kHvLifecycleQuarantined = 4;
constexpr LONG VcpuUninitialized = 0, VcpuVmxOn = 1, VcpuLaunched = 2;
constexpr LONG VcpuFailed = 3, VcpuParked = 4, VcpuStopped = 5;
constexpr LONG LaunchStageNone = 0, LaunchStageReady = 4, LaunchStageHandoff = 5;
constexpr LONG LaunchStageGuestActive = 6, LaunchStageParked = 7, LaunchStageAbort = 8;
constexpr LONG LaunchCheckReady = 4, VmcsCurrentStateNone = 0, VmcsCurrentStateActive = 1;
constexpr LONG TargetWorkExecuting = 2, HvFatalSnapshotEmpty = 0, kExitActionHalt = 4;
constexpr u32 HvTraceEventContractFail = 1, VM_EXIT_REASON_CPUID = 10;
constexpr u32 VM_ENTRY_INTR_INFO_VALID = 1U << 31;
constexpr u32 CONTROL_VM_ENTRY_INTR_INFO_FIELD = 0x4016, VM_EXIT_REASON = 0x4402;
constexpr u32 VM_EXIT_INSTRUCTION_LEN = 0x440C, GUEST_INTERRUPTIBILITY_INFO = 0x4824;
constexpr u32 GUEST_ACTIVITY_STATE = 0x4826, GUEST_RSP = 0x681C, GUEST_RIP = 0x681E;
constexpr u32 GUEST_RFLAGS = 0x6820, GUEST_PENDING_DBG_EXCEPTIONS = 0x6822;
constexpr u32 HOST_RIP = 0x6C16, HOST_RSP = 0x6C14;
constexpr u32 HvTraceEventVmEntryFailure = 2;

struct alignas(16) GuestContext {
    u64 GuestRip = 0, GuestRsp = 0, Rbp = 0, Rflags = 0, Rax = 0, Rcx = 0;
    u64 HaltVm = 0, AbortVm = 0;
};
struct TargetLaunchDpcWork {
    u32 ProcessorIndex = 0;
    PROCESSOR_NUMBER Target{};
    volatile LONG Generation = 0, State = 0, DpcQueued = 0, DpcCompleted = 0;
    volatile LONG TimedOut = 0, ObservedIrql = 0, ObservedProcessorTag = 0;
};
struct VcpuContext {
    alignas(64) u8 nmi_idt[knhv::kNativeNmiDeliveryOffset + sizeof(knhv::NativeNmiDelivery)]{};
    void* VmcsVirt = nullptr;
    u64 VmcsPhys = 0, HostStackTop = 0;
    void* HostStack = nullptr;
    u64 VmxHostIdtBase = 0;
    volatile LONG FatalSnapshotCommitState = 0, VmcsWriteFailed = 0, VmcsReadFailed = 0;
    volatile LONG VmcsValueMismatch = 0, TeardownRequest = 0, TeardownQuiesced = 0;
    volatile LONG LastExitAction = 0, State = 0, LaunchStage = 0, LaunchCheckStage = 0;
    volatile LONG VmcsCurrent = 0, VmExitCount = 0, LastEventSnapshotValid = 0;
    u64 LastVmResumeFlags = 0;
    u32 LastExitEntryFailure = 0, LastExitReasonRaw = 0, LastExitReasonBasic = 0;
    u32 LastExitInstructionLength = 0;
    u64 LastVmExitIntrInfo = 0, LastIdtVectoringInfo = 0, LastVmEntryIntrInfo = 0;
    u64 LastGuestInterruptibility = 0, LastGuestActivity = 0, LastGuestPendingDbgExceptions = 0;
    u64 LastGuestRip = 0, LastGuestRsp = 0, LastRflags = 0;
    struct { bool ready = false; } NativeLaunchPrepared;
    knhv::NativeLaunchRetargetPlan NativeLaunchPlan;
    knhv::NativeLaunchSourceState NativeLaunchSource;
    knhv::NativeLaunchSnapshot NativeLaunchCurrent;
    knhv::NativeLaunchRecord NativeLaunch;
    knhv::NativeLaunchAttempt NativeLaunchAttempt;
    knhv::NativeFirstExitControl first_exit;
    knhv::NativeFirstExitCanonicalRoot NativeFirstExitCanonical;
    u64 LastExitQualification = 0;
    long LastExitReason = 0;
    knhv::NativeVmEntryControl entry;
};
struct HostFaultRecord { volatile LONG CommitState = 0; };
extern VcpuContext* g_VcpuData;
extern u32 g_ProcessorCount, g_LinearAddressBits;
extern volatile LONG g_HvLifecycle, g_HvTargetActiveProcessor, g_HvTargetWorkGeneration;
extern TargetLaunchDpcWork* g_HvTargetLaunchDpcWork;
extern HostFaultRecord g_HvHostFaultRecord;
extern u8 g_XstateMode;
extern bool g_XsavesEnabled;
extern u32 g_XsaveStateSize;
extern u64 g_XsaveXcr0Mask, g_XsavesMask;
extern "C" knhv::NativeLaunchStackGuard g_HvNativeLaunchStackGuard;

// addresses identify the source; the fixture never executes these tokens
inline void (*const GuestStartThunk)() = reinterpret_cast<void (*)()>(0xFFFF800000300000ULL);
inline const u8* const HvNativeLaunchFirstCpuidInstruction = reinterpret_cast<const u8*>(0xFFFF800000300020ULL);
inline const u8* const HvNativeLaunchFirstCpuidContinuation = reinterpret_cast<const u8*>(0xFFFF800000300022ULL);
inline const u8* const HvNativeLaunchFarReturn = reinterpret_cast<const u8*>(0xFFFF800000300100ULL);
inline void (*const HvVmExitEntryPoint)() = reinterpret_cast<void (*)()>(0xFFFF800000400000ULL);
inline void (*const HvNativeLaunchExitEntry)() = reinterpret_cast<void (*)()>(0xFFFF800000400100ULL);

u64 FixtureReadCr4();
u64 FixtureReadCr3();
u64 GetIdtBase();
u64 FixtureTicks();
void* FixtureReturnAddress();
void FixtureDisable();
void FixturePause();
void FixtureCpuid(int registers[4], int leaf, int subleaf);
#define __cpuidex FixtureCpuid
#define __readcr4 FixtureReadCr4
#define __readcr3 FixtureReadCr3
#define __rdtsc FixtureTicks
#define _AddressOfReturnAddress FixtureReturnAddress
#define _disable FixtureDisable
#undef YieldProcessor
#define YieldProcessor FixturePause

u32 CurrentProcessorIndex();
int KeGetCurrentIrql();
USHORT KeQueryActiveGroupCount();
ULONG KeQueryActiveProcessorCountEx(USHORT group);
ULONG_PTR KeQueryGroupAffinity(USHORT group);
void KeGetCurrentProcessorNumberEx(PROCESSOR_NUMBER* processor);
ULONG KeGetProcessorIndexFromNumber(const PROCESSOR_NUMBER* processor);
ULONG_PTR KeIpiGenericCall(ULONG_PTR (*callback)(ULONG_PTR), ULONG_PTR epoch);
void IoGetStackLimits(ULONG_PTR* low, ULONG_PTR* high);
ULONG_PTR IoGetRemainingStackSize();
bool IsNativeProcessorReleased(VcpuContext& vcpu);
bool CanReleaseNativeNestedEntry(const VcpuContext& vcpu);
const char* NativeNestedReleaseFailure(const VcpuContext& vcpu);
bool CanReleaseNativeL2Probe(const VcpuContext& vcpu);
bool CanDrainNativeLaunchPeerNmi(const VcpuContext& vcpu, u32 cpu);
inline knhv::NativeRootNmiControl* NativeRootNmiControl(const VcpuContext& vcpu) {
    return reinterpret_cast<knhv::NativeRootNmiControl*>(const_cast<u8*>(vcpu.nmi_idt) + knhv::kNativeRootNmiOffset);
}
inline knhv::NativeNmiDelivery* NativeNmiDeliveryState(const VcpuContext& vcpu) {
    return reinterpret_cast<knhv::NativeNmiDelivery*>(const_cast<u8*>(vcpu.nmi_idt) + knhv::kNativeNmiDeliveryOffset);
}
inline knhv::NativeNmiBinding MakeNativeNmiBinding(const VcpuContext& vcpu, u32 cpu, u64 sequence) {
    return {reinterpret_cast<u64>(&vcpu), reinterpret_cast<u64>(vcpu.nmi_idt), vcpu.VmcsPhys,
        vcpu.HostStackTop - VMEXIT_FRAME_SIZE, cpu, sequence};
}
u64 HvVmPtrSt(u64* current);
inline bool VmxOk(u64 flags) { return (flags & 0x41) == 0; }
inline const knhv::NativeVmEntryControl* NativeEntryControl(const VcpuContext& vcpu) { return &vcpu.entry; }
inline knhv::NativeFirstExitControl* NativeFirstExitState(const VcpuContext& vcpu) {
    return const_cast<knhv::NativeFirstExitControl*>(&vcpu.first_exit);
}
bool InitializeNativeFirstExitState(VcpuContext&, u32);
bool ArmNativeFirstExit(VcpuContext&, const knhv::NativeLaunchFrameSource&);
bool PublishNativeFirstExitRoot(VcpuContext&, const GuestContext&);
bool HasNativeFirstExitCanonicalRoot(const VcpuContext&);
bool CanReleaseNativeFirstExitState(const VcpuContext&);
bool ArmNativeLaunchRecovery(VcpuContext&, const knhv::NativeLaunchFrameSource&);
bool BeginNativeLaunchRecovery(VcpuContext&);
bool ValidateNativeLaunchLateSource(const VcpuContext&);
u64 NativeInitialHostRip();
u64 NativeInitialHostRsp(const VcpuContext&);
extern "C" void HandleNativeLaunchFirstFailure(u64, void*, void*);
bool VmReadChecked(u64 field, u64* value);
void WriteHvTrace(VcpuContext*, u32, u32, u64, u64);
bool RetargetFrozenNativeLaunchState(VcpuContext&, u64, void*, void*);
bool ValidateFrozenNativeLaunchSource(VcpuContext&, knhv::NativeLaunchStackGuard&);
bool ReleaseNativeLaunchSource(VcpuContext&);
bool CanReleaseNativeLaunchSource(const VcpuContext&);
bool NativeCetBootstrapIsLive(const VcpuContext&);
extern "C" void AbortHvLaunch(u64 flags);
extern "C" void MarkCurrentVcpuRunning();
extern "C" ULONG_PTR EnablePreparedHvCallback(ULONG_PTR epoch);
extern "C" ULONG_PTR PrepareFrozenHvCallback(u64 epoch, void* stack, void* ip);
extern "C" void RunPreparedNativeLaunchFrozen();
bool NativeLaunchFreezeHeld();
bool ReadFrozenNativeLaunch(u32 cpu, u64& epoch);
bool MatchesFrozenNativeLaunch(u32 cpu, u64 epoch);
knhv::NativeLaunchAttemptCapture* PrepareFrozenNativeLaunchAttempt(VcpuContext&, u64 frame, u64 sequence);
bool ValidateFrozenNativeLaunchAttempt(const VcpuContext&);
bool ValidateFrozenNativeLaunchAttemptAtFirstExit(const VcpuContext&);
bool MatchesFrozenNativeFirstExit(u32 cpu, u64 epoch);
bool ObserveFrozenNativeLaunchExit(VcpuContext&, GuestContext&, u32 length);
void CompleteFrozenNativeLaunchExit(VcpuContext&, GuestContext&);
void FailFrozenNativeLaunch(VcpuContext&);
void PrintNativeLaunchFailureDiagnostics(u32 cpu);
void PrintNativeLaunchRetryDiagnostics(u32 cpu);
void FixturePassivePrint(const char* format, ...);
#define KNHV_PASSIVE_PRINT FixturePassivePrint
