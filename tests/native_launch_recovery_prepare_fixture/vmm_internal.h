#pragma once
#include <windows.h>
#include <array>
#include <cstring>
#include <cstddef>
// only planner endpoints cross a hosted link boundary; the lifecycle CPP is unchanged
#define BuildNativeLaunchRecoveryProgram HostedAddressIndependentPlanner
#include "knhv_native_launch_recovery.h"
#undef BuildNativeLaunchRecoveryProgram
#include "knhv_native_launch_source.h"
#include "knhv_native_root_nmi.h"
using knhv::u8; using knhv::u32; using knhv::u64;
namespace knhv { bool BuildNativeLaunchRecoveryProgram(const NativeLaunchRecoveryProgramInput&, NativeLaunchRecoveryProgram&); }
constexpr u32 PAGE_SIZE = 0x1000, VMEXIT_FRAME_SIZE = 0x1180;
constexpr u64 CR4_VMXE = 1ULL << 13;
static_assert(DISPATCH_LEVEL == 2);
using PHYSICAL_ADDRESS = LARGE_INTEGER;
constexpr LONG kHvLifecycleStarting = 1, kHvLifecycleQuarantined = 4;
constexpr LONG VcpuUninitialized = 0, VcpuVmxOn = 1, VcpuLaunched = 2, VcpuFailed = 3;
constexpr LONG VcpuStopped = 4, VcpuParked = 5;
constexpr LONG VmcsCurrentStateNone = 0, VmcsCurrentStateActive = 1, LaunchStageParked = 6;
struct VcpuContext {
    void* VmxOnVirt = nullptr; u64 VmxOnPhys = 0;
    void* VmcsVirt = nullptr; u64 VmcsPhys = 0, NativeVmcs02Phys = 0, MsrBitmapPhys = 0;
    void* VmxHostIdt = nullptr; u64 VmxHostIdtBase = 0;
    void* HostStack = nullptr; u64 HostStackTop = 0;
    void* NativeRecoveryVmcsVirt = nullptr; u64 NativeRecoveryVmcsPhys = 0;
    volatile LONG State = 0, VmcsCurrent = 0, LaunchStage = 0, TeardownRequest = 0;
    u32 RevisionId = 0; u64 VmxBasic = 0, OriginalCr0 = 0, OriginalCr4 = 0;
    knhv::VmxCapabilitySample NestedCapabilitySample{};
    knhv::NativeLaunchSnapshot NativeLaunchPrepared{};
    knhv::NativeLaunchSourceState NativeLaunchSource{};
    knhv::NativeLaunchAttempt NativeLaunchAttempt{};
    knhv::NativeLaunchRecoveryBacking NativeRecovery{};
    knhv::NativeVmEntryControl entry{};
    bool canonical = false;
};
extern VcpuContext* g_VcpuData;
extern u32 g_ProcessorCount;
extern volatile LONG g_HvLifecycle;
extern bool g_CetVmcsEnabled;
u32 CurrentProcessorIndex(); u32 KeGetCurrentIrql();
u64 FixtureReadCr0(); u64 FixtureReadCr3(); u64 FixtureReadCr4();
u64 NormalizeCr3(u64,u64);
#define __readcr0 FixtureReadCr0
#define __readcr3 FixtureReadCr3
#define __readcr4 FixtureReadCr4
void FixtureDisable();
#define _disable FixtureDisable
PHYSICAL_ADDRESS MmGetPhysicalAddress(void*);
#undef RtlZeroMemory
#undef MemoryBarrier
#undef YieldProcessor
inline void RtlZeroMemory(void* p, std::size_t n) { std::memset(p, 0, n); }
inline void MemoryBarrier() {}
inline void YieldProcessor() {}
inline const knhv::NativeVmEntryControl* NativeEntryControl(const VcpuContext& v) { return &v.entry; }
inline knhv::NativeFirstExitControl* NativeFirstExitState(const VcpuContext& v) {
    return reinterpret_cast<knhv::NativeFirstExitControl*>(static_cast<u8*>(v.VmxHostIdt) + knhv::kNativeFirstExitOffset);
}
inline knhv::NativeRootNmiControl* NativeRootNmiControl(const VcpuContext& v) {
    return reinterpret_cast<knhv::NativeRootNmiControl*>(static_cast<u8*>(v.VmxHostIdt) + knhv::kNativeRootNmiOffset);
}
bool HasNativeFirstExitCanonicalRoot(const VcpuContext&);
bool NativeLaunchFreezeHeld();
u64 HvVmClear(u64*); u64 HvVmPtrLd(u64*); u64 HvVmPtrSt(u64*);
u64 HvVmWrite(u64,u64); u64 HvVmReadChecked(u64,u64*);
inline bool VmxOk(u64 flags) { return (flags & 0x41U) == 0; }
bool InitializeNativeLaunchRecovery(VcpuContext&,u32);
bool PrepareNativeLaunchRecovery(VcpuContext&);
bool CanReleaseNativeLaunchRecovery(const VcpuContext&);
