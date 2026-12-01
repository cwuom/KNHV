#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <warning.h>
#include "knhv_native_launch_recovery.h"
#include "knhv_native_launch_attempt.h"
#include "knhv_native_launch_source.h"
#include "knhv_native_root_nmi.h"
using knhv::u8;
using knhv::u32;
using knhv::u64;
constexpr int IPI_LEVEL = 14;
constexpr LONG kHvLifecycleStarting = 1, VcpuVmxOn = 2, VcpuLaunched = 3, VcpuFailed = 5;
constexpr LONG VmcsCurrentStateNone = 0, VmcsCurrentStateActive = 1, LaunchStageAbort = 8;
constexpr u32 VM_EXIT_REASON = 0x4402, VM_EXIT_INSTRUCTION_LEN = 0x440C, VM_EXIT_INTR_INFO = 0x4404;
struct VcpuContext {
    u64 VmcsPhys = 0, NativeRecoveryVmcsPhys = 0, VmxHostIdtBase = 0;
    void* HostStack = nullptr;
    u64 OriginalCr0 = 0, OriginalCr4 = 0;
    volatile LONG State = 0, VmcsCurrent = 0, VmcsReadFailed = 0, VmcsWriteFailed = 0, LaunchStage = 0;
    knhv::NativeLaunchRecord NativeLaunch{};
    knhv::NativeLaunchSnapshot NativeLaunchCurrent{};
    knhv::NativeLaunchAttempt NativeLaunchAttempt{};
    knhv::NativeLaunchSourceState NativeLaunchSource{};
    knhv::NativeLaunchRecoveryBacking NativeRecovery{};
    knhv::VmxCapabilitySample NestedCapabilitySample{};
    knhv::NativeVmEntryControl entry{};
    knhv::NativeFirstExitControl first{};
    knhv::NativeRootNmiControl nmi{};
    knhv::NativeLaunchRecoveryControl recovery{};
};
extern VcpuContext* g_VcpuData;
extern u32 g_ProcessorCount;
extern volatile LONG g_HvLifecycle;
extern bool g_CetVmcsEnabled;
inline const u8* const HvNativeLaunchRecoveryGuest = reinterpret_cast<const u8*>(0xFFFF800000010000ULL);
inline const u8* const HvNativeLaunchRecoveryInstruction = reinterpret_cast<const u8*>(0xFFFF800000010004ULL);
inline const u8* const HvNativeLaunchRecoveryExit = reinterpret_cast<const u8*>(0xFFFF800000020000ULL);
inline knhv::NativeLaunchRecoveryControl* NativeLaunchRecoveryState(const VcpuContext& vcpu) {
    return const_cast<knhv::NativeLaunchRecoveryControl*>(&vcpu.recovery);
}
inline knhv::NativeFirstExitControl* NativeFirstExitState(const VcpuContext& vcpu) {
    return const_cast<knhv::NativeFirstExitControl*>(&vcpu.first);
}
inline knhv::NativeRootNmiControl* NativeRootNmiControl(const VcpuContext& vcpu) {
    return const_cast<knhv::NativeRootNmiControl*>(&vcpu.nmi);
}
inline const knhv::NativeVmEntryControl* NativeEntryControl(const VcpuContext& vcpu) { return &vcpu.entry; }
u32 CurrentProcessorIndex();
int KeGetCurrentIrql();
u64 GetIdtBase();
u64 FixtureCr0();
u64 FixtureCr3();
u64 FixtureCr4();
#define __readcr0 FixtureCr0
#define __readcr3 FixtureCr3
#define __readcr4 FixtureCr4
bool MatchesFrozenNativeLaunch(u32 cpu, u64 epoch);
bool MatchesFrozenNativeFirstExit(u32 cpu, u64 epoch);
bool ValidateFrozenNativeLaunchAttemptAtFirstExit(const VcpuContext& vcpu);
bool ValidateNativeLaunchLateSource(const VcpuContext& vcpu);
bool SeedNativeLaunchRecoveryPacket(VcpuContext& vcpu);
bool CaptureNativeLaunchRecoveryReturn(VcpuContext& vcpu);
inline bool VmxOk(u64 flags) { return (flags & 0x41U) == 0; }
extern "C" {
u64 HvVmPtrSt(u64* value);
u64 HvVmWrite(u64 field, u64 value);
u64 HvVmReadChecked(u64 field, u64* value);
__declspec(noreturn) void HvLaunchNativeRecovery(knhv::NativeLaunchRecoveryControl* control);
u64 PrepareNativeLaunchRecoveryVmcs(knhv::NativeLaunchRecoveryControl* control);
u64 ConfirmNativeLaunchRecoveryExit(knhv::NativeLaunchRecoveryControl* control);
}
bool ArmNativeLaunchRecovery(VcpuContext& vcpu, const knhv::NativeLaunchFrameSource& source);
bool BeginNativeLaunchRecovery(VcpuContext& vcpu);
bool ConsumeNativeLaunchRecoveredFailure(VcpuContext& vcpu);
