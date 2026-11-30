#pragma once

#include "knhv_native_msr_host_runtime.h"
#include "knhv_native_vm_entry.h"
#include "knhv_native_vmexit.h"
#include "knhv_nested_entry.h"

namespace knhv {

enum class NativeVmxAbortStatus : u32 { Idle, Prepared, Shutdown, Failed };
enum class NativeVmxAbortStep : u32 { None, Prepare, Current02, Write, Readback, FinalCurrent, Control, Complete };
struct NativeVmxAbortInput {
    NestedEntryCoordinator* owner = nullptr;
    const NestedEntryTicket* ticket = nullptr;
    const NativeVmexitCapture* capture = nullptr;
    const NativeMsrTransferState* transfer = nullptr;
    const NativeMsrExitAssembly* assembly = nullptr;
    const NativeVmxMsrBank* bank = nullptr;
    NativeVmEntryControl* control = nullptr;
    NativeMsrTransferInput descriptors{};
    NativeMsrLiveIdentity expected{};
    u64 root_owner = 0;
    u64 vmcs01 = 0;
    u64 vmcs02 = 0;
};
struct NativeVmxAbortState {
    NativeVmxAbortInput source{};
    NativeMsrTransferState failure{};
    NativeMsrListsPlan lists{};
    u64 feature_control = 0;
    NativeMemoryResult write_result{};
    NativeMemoryResult read_result{};
    u64 region_gpa = 0;
    u64 indicator_address = 0;
    u32 code = 0;
    u32 observed_indicator = 0;
    u32 raw_exit_reason = 0;
    NativeVmxAbortStatus status = NativeVmxAbortStatus::Idle;
    NativeVmxAbortStep step = NativeVmxAbortStep::None;
    bool write_attempted = false;
    bool written = false;
    bool confirmed = false;
    bool entry_failure = false;
};

bool PrepareNativeVmxAbort(const NativeVmxAbortInput& input, NativeVmxAbortState& state);
bool ValidateNativeVmxAbort(const NativeVmxAbortInput& input, const NativeVmxAbortState& state);
bool SealNativeVmxAbort(const NativeVmxAbortInput& input, NativeVmxAbortState& state);
bool IsNativeVmxAbortParkReady(const NativeVmxAbortInput& input, const NativeVmxAbortState& state);
bool CanReleaseNativeVmxAbort(const NativeVmxAbortState& state);
bool IsNativeVmxAbortAccess(const NativeVmxAbortState& state, u64 address, u32 length, NativeMemoryAccess mode);

inline bool FailNativeVmxAbort(NativeVmxAbortState& state) {
    state.status = NativeVmxAbortStatus::Failed;
    if (state.source.owner != nullptr) state.source.owner->quarantined = true;
    return false;
}

template <typename Ops>
NativeMemoryResult WriteNativeVmxAbortIndicator(Ops& ops, u64 address, u32 value) {
    if ((address & 0xFFFU) != 4 || value == 0) return {};
    u32 type = 0;
    const auto status = ops.Prepare(address, 4, NativeMemoryAccess::Write, type);
    if (status != NativeMemoryStatus::Success) return {status, 0};
    auto result = ops.Write(address, value, type);
    if (!ops.Identity() || (result.status == NativeMemoryStatus::Success && result.transferred != 4))
        result.status = NativeMemoryStatus::HostFailure;
    return result;
}

template <typename Ops>
NativeMemoryResult ReadNativeVmxAbortIndicator(Ops& ops, u64 address, u32& value) {
    if ((address & 0xFFFU) != 4) return {};
    u32 type = 0;
    const auto status = ops.Prepare(address, 4, NativeMemoryAccess::Read, type);
    if (status != NativeMemoryStatus::Success) return {status, 0};
    u32 local = 0;
    auto result = ops.Read(address, local, type);
    if (!ops.Identity() || (result.status == NativeMemoryStatus::Success && result.transferred != 4))
        result.status = NativeMemoryStatus::HostFailure;
    if (result.status == NativeMemoryStatus::Success) value = local;
    return result;
}

template <typename Ops>
bool CommitNativeVmxAbort(Ops& ops, const NativeVmxAbortInput& input, NativeVmxAbortState& state) {
    if (!PrepareNativeVmxAbort(input, state)) return false;
    u64 current = 0;
    state.step = NativeVmxAbortStep::Current02;
    if (!ops.Identity() || !ops.ReadCurrent(current) || current != input.vmcs02) return FailNativeVmxAbort(state);
    state.step = NativeVmxAbortStep::Write;
    state.write_attempted = true;
    state.write_result = WriteNativeVmxAbortIndicator(ops, state.indicator_address, state.code);
    state.written = state.write_result.transferred == 4;
    if (state.write_result.status != NativeMemoryStatus::Success || !state.written) return FailNativeVmxAbort(state);
    state.step = NativeVmxAbortStep::Readback;
    state.read_result = ReadNativeVmxAbortIndicator(ops, state.indicator_address, state.observed_indicator);
    if (state.read_result.status != NativeMemoryStatus::Success || state.read_result.transferred != 4 ||
        state.observed_indicator != state.code) return FailNativeVmxAbort(state);
    state.confirmed = true;
    state.step = NativeVmxAbortStep::FinalCurrent;
    if (!ops.Identity() || !ops.ReadCurrent(current) || current != input.vmcs02) return FailNativeVmxAbort(state);
    return SealNativeVmxAbort(input, state) || FailNativeVmxAbort(state);
}

}  // namespace knhv
