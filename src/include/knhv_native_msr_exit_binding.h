#pragma once

#include "knhv_native_msr_entry_shadow.h"
#include "knhv_native_vmx_abort.h"

namespace knhv {

struct NativeExitMsrBindInput {
    const NestedEntryCoordinator* owner = nullptr;
    const NestedEntryTicket* ticket = nullptr;
    const NativeMsrListPreflight* preflight = nullptr;
    const NativeHost12Snapshot* host = nullptr;
    const NativeVmxMsrBank* bank = nullptr;
    const NativeVmcsImage* source01 = nullptr;
    const NativeVmxAbortState* abort = nullptr;
    NativeMsrShadowIdentity source{};
};

bool DescribeNativeExitMsrArea(const NativeExitMsrBindInput& input, NativeMsrExitArea& area);

enum class NativeExitMsrScope : u32 { Stage, Capture, Resume };
enum class NativeExitMsrCheckStatus : u32 { Idle, Success, Failed };
enum class NativeExitMsrCheckStep : u32 { None, Identity, Current, Read, FinalCurrent, Complete };
struct NativeExitMsrHardwareCheck {
    NativeMsrLiveIdentity capture{};
    u64 observed[4]{};
    u32 failure_field = ~u32{0};
    NativeExitMsrCheckStatus status = NativeExitMsrCheckStatus::Idle;
    NativeExitMsrCheckStep step = NativeExitMsrCheckStep::None;
    NativeExitMsrScope scope = NativeExitMsrScope::Stage;
};

// provenance remains valid after restoring VMCS01; consumers check their own phase
inline bool IsNativeExitMsrCaptureReady(const NativeExitMsrHardwareCheck& checked, const NativeMsrLiveIdentity& expected,
    const NativeMsrExitAssembly& assembly, bool entry_failure) {
    if (checked.status != NativeExitMsrCheckStatus::Success || checked.step != NativeExitMsrCheckStep::Complete ||
        checked.scope != NativeExitMsrScope::Capture || !MatchNativeMsrLiveIdentity(checked.capture, expected) ||
        !IsNativeMsrHostSource(assembly, expected, entry_failure)) return false;
    for (const auto value : checked.observed) if (value != 0) return false;
    return true;
}

template <typename Ops>
bool VerifyNativeExitMsrHardware(Ops& ops, u64 expected, NativeExitMsrHardwareCheck& state) {
    if (state.status == NativeExitMsrCheckStatus::Failed) return false;
    state.status = NativeExitMsrCheckStatus::Failed;
    state.capture = {};
    state.step = NativeExitMsrCheckStep::Identity;
    state.failure_field = ~u32{0};
    if (!IsNativeVmcsFrame(expected) || !ops.Identity()) return false;
    u64 current = 0;
    state.step = NativeExitMsrCheckStep::Current;
    if (!ops.ReadCurrent(current) || current != expected) return false;
    constexpr u32 fields[] = {kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount,
        kVmcsFieldVmexitMsrStoreAddress, kVmcsFieldVmexitMsrLoadAddress};
    for (u32 index = 0; index < 4; ++index) {
        state.step = NativeExitMsrCheckStep::Read;
        state.failure_field = fields[index];
        if (!ops.Identity() || !ops.ReadField(fields[index], state.observed[index]) || state.observed[index] != 0) return false;
    }
    state.step = NativeExitMsrCheckStep::FinalCurrent;
    if (!ops.ReadCurrent(current) || current != expected || !ops.Identity()) return false;
    state.step = NativeExitMsrCheckStep::Complete;
    state.failure_field = ~u32{0};
    state.status = NativeExitMsrCheckStatus::Success;
    return true;
}

}  // namespace knhv
