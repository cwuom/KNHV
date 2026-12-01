#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include "knhv_native_launch_recovery.h"
#include "knhv_native_launch_source.h"
using knhv::u8;
using knhv::u16;
using knhv::u32;
using knhv::u64;
constexpr int IPI_LEVEL = 14;
#ifndef HIGH_LEVEL
#define HIGH_LEVEL 15
#endif
constexpr LONG kHvLifecycleStarting = 1, VcpuVmxOn = 1, VcpuLaunched = 2;
constexpr LONG VmcsCurrentStateActive = 1;
struct VcpuContext {
    u64 VmcsPhys = 0, VmxHostIdtBase = 0, OriginalCr0 = 0, OriginalCr4 = 0;
    u64 NativeRecoveryVmcsPhys = 0;
    void* NativeRecoveryVmcsVirt = nullptr;
    u64 HostSegmentSelectorsHigh = 0, HostTrBase = 0, HostTrLimit = 0, HostTrAr = 0;
    volatile LONG State = 0, VmcsCurrent = 0;
    knhv::NativeLaunchRecord NativeLaunch{};
    knhv::NativeLaunchSnapshot NativeLaunchCurrent{};
    knhv::NativeLaunchRetargetPlan NativeLaunchPlan{};
    knhv::NativeLaunchAttempt NativeLaunchAttempt{};
    knhv::NativeLaunchSourceState NativeLaunchSource{};
    knhv::NativeLaunchRecoveryBacking NativeRecovery{};
};
extern VcpuContext* g_VcpuData;
extern u32 g_ProcessorCount;
extern volatile LONG g_HvLifecycle;
u32 CurrentProcessorIndex();
int KeGetCurrentIrql();
bool MatchesFrozenNativeLaunch(u32 cpu, u64 epoch);
bool ValidateNativeLaunchLateSource(const VcpuContext& vcpu);
bool ValidateFrozenNativeLaunchReturnMappings(VcpuContext& vcpu);
bool ReadFrozenNativeLaunchStack(VcpuContext& vcpu, u64 address, void* buffer, u32 bytes);
u64 HvVmPtrSt(u64* current);
inline bool VmxOk(u64 flags) { return (flags & 0x41U) == 0; }
inline knhv::NativeLaunchRecoveryControl* NativeLaunchRecoveryState(const VcpuContext& vcpu) {
    return vcpu.VmxHostIdtBase == 0 ? nullptr : reinterpret_cast<knhv::NativeLaunchRecoveryControl*>(
        vcpu.VmxHostIdtBase + knhv::kNativeLaunchRecoveryOffset);
}
extern const u8* HvNativeLaunchRecoveryNativeBegin;
extern const u8* HvNativeLaunchRecoveryNativeEnd;
extern const u8* HvNativeLaunchFarReturn;
extern const u8* HvNativeLaunchReturned;
bool SeedNativeLaunchRecoveryPacket(VcpuContext& vcpu);
bool CaptureNativeLaunchRecoveryReturn(VcpuContext& vcpu);
u32 NativeLaunchRecoverySourceRanges(const VcpuContext& vcpu, knhv::NativeLaunchSourceRangeInput* ranges, u32 capacity);
