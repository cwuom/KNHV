#pragma once
#include <windows.h>
#include <dpfilter.h>
#include <array>
#include <cstring>
#include "knhv_native_handoff.h"
#include "knhv_native_return_proof.h"
#include "knhv_native_return_mapping.h"
#include "knhv_native_vm_entry.h"
#include "knhv_native_nested_release.h"
using knhv::u8; using knhv::u32; using knhv::u64;
constexpr u32 PAGE_SIZE = 4096, VMEXIT_FRAME_SIZE = 0x1180;
constexpr u32 IPI_LEVEL = 14;
constexpr LONG kHvLifecycleStopping = 3;
constexpr LONG VcpuLaunched = 3, VcpuTearingDown = 6;
constexpr LONG LaunchStageGuestActive = 10, LaunchStageTeardown = 11;
constexpr LONG VmcsCurrentStateActive = 1;
constexpr u64 HYPERVISOR_MAGIC = 0x1234, VMCALL_UNLOAD = 0xDEADBEEF;
constexpr u64 VMCALL_RETURN_PREFLIGHT = 0xDEADBEF0;
constexpr u32 GUEST_CR3 = 0x6802, CPU_BASED_INVLPG_EXITING = 1U << 9;
constexpr u32 MSR_IA32_S_CET = 0x6A2, MSR_IA32_EFER = 0xC0000080;
struct GuestContext {
    u64 Rax = 0, Rcx = 0, Rdx = 0, R8 = 0, R9 = 0, R10 = 0, R11 = 0;
    u64 GuestRsp = 0, GuestSsp = 0, GuestCr0 = 0, GuestCr3 = 0, GuestCr4 = 0;
    u64 GuestEfer = 0, GuestPat = 0, GuestSCet = 0, GuestCs = 0, GuestSs = 0;
    u64 Rflags = 0, GuestRip = 0;
    u32 HaltVm = 0, AbortVm = 0;
};
struct VcpuContext {
    volatile LONG State = VcpuLaunched, LaunchStage = LaunchStageGuestActive;
    volatile LONG TeardownRequest = 0, VmcsCurrent = VmcsCurrentStateActive;
    volatile LONG VmExitCount = 0;
    u64 VmcsPhys = 0x9000, HostStackTop = 0, LastGuestRip = 0;
    u64 LastGuestRsp = 0, LastRflags = 0, LastExitInstructionLength = 3;
    volatile LONG NativeTeardownRejectMask = 0;
    u32 LastExitReasonBasic = 18, LastExitEntryFailure = 0;
    knhv::NativeHandoffState NativeHandoff{};
    knhv::NativeReturnProof NativeReturnProof{};
    knhv::NativeReturnMappingPlan NativeReturnPlan{};
    knhv::NativeVmEntryControl entry{};
    knhv::NativeNestedReleaseDisposition nested = knhv::NativeNestedReleaseDisposition::Released;
    bool native = false, has_entry = true;
};
extern VcpuContext* g_VcpuData;
extern u32 g_ProcessorCount, g_LinearAddressBits;
extern volatile LONG g_HvLifecycle;
extern bool g_CetVmcsEnabled;
u32 CurrentProcessorIndex(); u32 KeGetCurrentIrql();
USHORT KeQueryActiveGroupCount(); ULONG KeQueryActiveProcessorCountEx(USHORT);
KAFFINITY KeQueryGroupAffinity(USHORT);
void KeGetCurrentProcessorNumberEx(PROCESSOR_NUMBER*);
ULONG KeGetProcessorIndexFromNumber(PROCESSOR_NUMBER*);
LONG KeGetProcessorNumberFromIndex(ULONG, PROCESSOR_NUMBER*);
ULONG_PTR KeIpiGenericCall(ULONG_PTR (*)(ULONG_PTR), ULONG_PTR);
ULONG_PTR StopHvCallback(ULONG_PTR);
bool CanReleaseNativeNestedExecution(const VcpuContext&);
knhv::NativeNestedReleaseDisposition ClassifyNativeNestedExecution(const VcpuContext&);
bool IsNativeProcessorReleased(const VcpuContext&);
bool ReadFrozenNativeStop(u32, u64&); bool MatchesFrozenNativeStop(u32, u64);
bool HandleNativeReturnPreflight(GuestContext*);
void HvCall(u64, u64, u64, u64);
u64 FixtureFlags(); void FixtureDisable(); void FixtureEnable();
#define __readeflags FixtureFlags
#define _disable FixtureDisable
#define _enable FixtureEnable
ULONG DbgPrintEx(ULONG, ULONG, const char*, ...);
// keep the hosted DDI bridge consistent with the production logging macro
#define KNHV_PASSIVE_PRINT(...)                                                \
    do {                                                                      \
        if (KeGetCurrentIrql() == PASSIVE_LEVEL) {                              \
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, __VA_ARGS__);     \
        }                                                                     \
    } while (0)
#ifndef NT_SUCCESS
#define NT_SUCCESS(status) (static_cast<LONG>(status) >= 0)
#endif
#undef YieldProcessor
inline void YieldProcessor() {}
u64 FixtureTsc(); u64 FixtureCr0(); u64 FixtureCr3(); u64 FixtureCr4(); u64 FixtureMsr(u32);
#define __rdtsc FixtureTsc
#define __readcr0 FixtureCr0
#define __readcr3 FixtureCr3
#define __readcr4 FixtureCr4
#define __readmsr FixtureMsr
#define HvNativeReturnPreflightInstruction reinterpret_cast<void*>(0xFFFF800000010000ULL)
#define HvNativeCallInstruction reinterpret_cast<void*>(0xFFFF800000020000ULL)
#define HvNativeCallContinuation reinterpret_cast<void*>(0xFFFF800000020003ULL)
#define HvNativeCallFarReturn reinterpret_cast<void*>(0xFFFF800000030000ULL)
inline const knhv::NativeVmEntryControl* NativeEntryControl(const VcpuContext& v) {
    return v.has_entry ? &v.entry : nullptr;
}
inline knhv::NativeHandoffBinding MakeNativeHandoffBinding(const VcpuContext& v, u32 cpu, u64 seq, u64 attempt) {
    return {reinterpret_cast<u64>(&v), v.HostStackTop - VMEXIT_FRAME_SIZE, v.VmcsPhys, seq, attempt, cpu};
}
u64 HvVmPtrSt(u64*); bool VmReadChecked(u32, u64*);
inline bool VmxOk(u64 flags) { return (flags & 0x41U) == 0; }
