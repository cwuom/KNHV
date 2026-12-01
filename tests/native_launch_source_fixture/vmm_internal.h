#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <warning.h>
#include <cstddef>
#include "knhv_native_launch_source.h"
#include "knhv_native_launch_commit.h"

using knhv::u8;
using knhv::u32;
using knhv::u64;
constexpr u32 PAGE_SIZE = 4096;
#ifndef DISPATCH_LEVEL
#define DISPATCH_LEVEL 2
#endif
constexpr int IPI_LEVEL = 14;
#ifndef HIGH_LEVEL
#define HIGH_LEVEL 15
#endif
static_assert(HIGH_LEVEL == 15);
using PHYSICAL_ADDRESS = LARGE_INTEGER;
constexpr LONG kHvLifecycleStarting = 1, VcpuVmxOn = 1, VcpuLaunched = 2;
constexpr LONG VmcsCurrentStateActive = 1;
constexpr u64 CR4_LA57 = 1ULL << 12;
constexpr u32 MSR_IA32_EFER = 0xC0000080U, MSR_IA32_PAT = 0x277;
constexpr u32 MDL_PAGES_LOCKED = 2;
constexpr ULONG NormalPagePriority = 16, MdlMappingNoWrite = 0x80000000U;
constexpr ULONG MdlMappingNoExecute = 0x40000000U;
enum LOCK_OPERATION { IoReadAccess, IoWriteAccess, IoModifyAccess };
enum KPROCESSOR_MODE { KernelMode, UserMode };
struct MDL {
    u32 MdlFlags = 0, bytes = 0;
    u64 original = 0, pfns[64]{};
    void* mapped = nullptr;
};
using PMDL = MDL*;
struct VcpuContext {
    u64 VmcsPhys = 0;
    volatile LONG State = 0, VmcsCurrent = 0;
    struct { bool ready = false; } NativeLaunchPrepared;
    knhv::NativeLaunchRecord NativeLaunch{};
    knhv::NativeLaunchSourceState NativeLaunchSource{};
};
extern VcpuContext* g_VcpuData;
extern u32 g_ProcessorCount, g_LinearAddressBits;
extern volatile LONG g_HvLifecycle;
u32 CurrentProcessorIndex();
int KeGetCurrentIrql();
u64 FixtureReadCr0();
u64 FixtureReadCr3();
u64 FixtureReadCr4();
u64 FixtureReadMsr(u32 index);
void* FixtureReturnAddress();
void* KeGetCurrentThread();
void* PsGetCurrentProcess();
LONG64 FixtureReadNoFence64(const volatile LONG64* address);
#define __readcr0 FixtureReadCr0
#define __readcr3 FixtureReadCr3
#define __readcr4 FixtureReadCr4
#define __readmsr FixtureReadMsr
#define _AddressOfReturnAddress FixtureReturnAddress
#ifdef ReadNoFence64
#undef ReadNoFence64
#endif
#define ReadNoFence64 FixtureReadNoFence64
void IoGetStackLimits(ULONG_PTR* low, ULONG_PTR* high);
BOOLEAN MmIsAddressValid(void* address);
PHYSICAL_ADDRESS MmGetPhysicalAddress(void* address);
PMDL IoAllocateMdl(void* address, ULONG bytes, BOOLEAN secondary, BOOLEAN quota, void* irp);
void MmProbeAndLockPages(PMDL mdl, KPROCESSOR_MODE mode, LOCK_OPERATION operation);
u64* MmGetMdlPfnArray(PMDL mdl);
ULONG MmGetMdlByteCount(PMDL mdl);
void* MmGetSystemAddressForMdlSafe(PMDL mdl, ULONG priority);
void MmUnlockPages(PMDL mdl);
void IoFreeMdl(PMDL mdl);
bool NativeLaunchFreezeHeld();
bool MatchesFrozenNativeLaunch(u32 cpu, u64 epoch);
u64 HvVmPtrSt(u64* vmcs);
inline bool VmxOk(u64 flags) { return (flags & 0x41U) == 0; }
bool PrepareNativeLaunchSource(VcpuContext& vcpu);
bool ValidateFrozenNativeLaunchSource(VcpuContext& vcpu, knhv::NativeLaunchStackGuard& guard);
bool ReleaseNativeLaunchSource(VcpuContext& vcpu);
bool CanReleaseNativeLaunchSource(const VcpuContext& vcpu);
bool ValidateNativeLaunchLateSource(const VcpuContext& vcpu);
bool ReadFrozenNativeLaunchStack(VcpuContext& vcpu, u64 address, void* buffer, u32 bytes);
u32 NativeLaunchRecoverySourceRanges(const VcpuContext& vcpu, knhv::NativeLaunchSourceRangeInput* ranges, u32 capacity);
bool ValidateFrozenNativeLaunchReturnMappings(VcpuContext& vcpu);
