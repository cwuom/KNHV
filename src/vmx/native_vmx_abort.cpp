#include "nested_vmx_internal.h"
#include "native_host_memory_internal.h"

namespace knhv_native {
namespace {
using namespace knhv;

NativeMsrLiveIdentity CurrentSource(const VcpuContext& vcpu) {
    const auto& entry = *vcpu.NativeEntry;
    return {vcpu.NestedCapabilitySample.generation, entry.coordinator.epoch, entry.ticket.sequence,
        entry.live02_serial, vcpu.NativeVmcs02Phys, vcpu.NestedCapabilitySample.logical_index,
        entry.coordinator.generation, NativeMsrLiveOrigin::Normal02};
}

NativeVmxAbortInput Input(VcpuContext& vcpu, NativeMsrListKind kind) {
    auto& entry = *vcpu.NativeEntry;
    NativeVmxAbortInput input{};
    input.owner = &entry.coordinator;
    input.ticket = &entry.ticket;
    input.capture = &entry.exit_capture;
    input.transfer = kind == NativeMsrListKind::ExitStore ? &entry.exit_store : &entry.exit_load;
    input.assembly = &entry.exit_assembly;
    input.bank = &entry.vmx_msrs;
    input.control = NativeEntryControl(vcpu);
    input.expected = CurrentSource(vcpu);
    input.root_owner = reinterpret_cast<u64>(&vcpu);
    input.vmcs01 = vcpu.VmcsPhys;
    input.vmcs02 = vcpu.NativeVmcs02Phys;
    input.descriptors.lists = &entry.plan02.msr_lists;
    input.descriptors.physical_bits = entry.host_capabilities.capabilities.physical_bits;
    input.descriptors.vmx_basic = vcpu.NestedCapabilitySample.vmx_basic;
    input.descriptors.vmx_misc = entry.host_capabilities.vmx_misc;
    input.descriptors.vmx_misc_known = entry.host_capabilities.vmx_misc_known;
    return input;
}

bool Owned(VcpuContext& vcpu, const NativeVmxAbortInput& input, bool shutdown) {
    const auto& entry = *vcpu.NativeEntry;
    const auto& host = entry.host_capabilities;
    const auto& source = input.transfer->access.kind == NativeMsrListKind::ExitStore ? entry.exit_store_source : entry.exit_load_source;
    const auto state = InterlockedCompareExchange(&vcpu.State, 0, 0);
    if (!HasNativeVmxMsrData(vcpu) || vcpu.NestedState == nullptr || entry.coordinator.vcpu != vcpu.NestedState ||
        CurrentProcessorIndex() != input.expected.cpu || (state != VcpuLaunched && (!shutdown || state != VcpuParked)) ||
        !host.ready || host.generation != input.expected.capability_generation || host.logical_index != input.expected.cpu ||
        !entry.vmcs02_active || !entry.continuation_valid || !entry.programming.Succeeded() || entry.memory.active ||
        entry.physical_launched != !entry.exit_capture.entry_failure || vcpu.NativeVmcs02Verified != 1 || vcpu.NativeL2ProbeStatus == 1 ||
        !MatchNativeMsrLiveIdentity(source, input.expected)) return false;
    if (input.transfer->access.kind == NativeMsrListKind::ExitStore) {
        if (entry.exit_capture.entry_failure ||
            ReadNativeMsrLive(entry.live02, input.expected, 0xC0000100U).status != NativeMsrValueStatus::Success) return false;
    } else if (entry.host_runtime01.status != NativeMsrHostStatus::Failed || !entry.reflection.Succeeded() ||
        entry.exit_load_target != vcpu.VmcsPhys || !MatchNativeMsrLiveIdentity(entry.host_runtime01.capture, input.expected) ||
        (!entry.exit_capture.entry_failure && (entry.exit_store.status != NativeMsrTransferStatus::Success ||
            !MatchNativeMsrLiveIdentity(entry.exit_store_source, input.expected)))) return false;
    return shutdown ? IsNativeVmxAbortParkReady(input, entry.vmx_abort) : ValidateNativeVmxAbort(input, entry.vmx_abort);
}

struct Access {
    VcpuContext& vcpu;
    const NativeVmxAbortInput& input;
    HostWindow* window = nullptr;
    u64 guest_cr0 = 0;

    bool Identity() const {
        u64 current = 0;
        return Owned(vcpu, input, false) && VmxOk(HvVmPtrSt(&current)) && current == input.vmcs02;
    }
    bool ReadCurrent(u64& value) const { MemoryBarrier(); return VmxOk(HvVmPtrSt(&value)); }
    NativeMemoryStatus Prepare(u64 address, u32 length, NativeMemoryAccess mode, u32& type) const {
        const auto* memory = g_native_host_memory;
        const u32 cpu = input.expected.cpu;
        if (!Identity() || !IsNativeVmxAbortAccess(vcpu.NativeEntry->vmx_abort, address, length, mode) ||
            memory == nullptr || memory->ready != 1 || cpu >= memory->cpu_count || window == nullptr ||
            memory->windows[cpu] != window || window->vcpu != &vcpu || window->cpu != cpu ||
            window->ready != 1 || window->probe_status != 2) return NativeMemoryStatus::HostFailure;
        const auto status = CheckNativePhysicalContext(*window, guest_cr0);
        if (status != NativeMemoryStatus::Success) return status;
        const auto cache = SelectNativeMsrListMemoryType(input.descriptors.vmx_basic, window->host_pat, type);
        if (cache != NativeMemoryStatus::Success) return cache;
        return Identity() ? NativeMemoryStatus::Success : NativeMemoryStatus::HostFailure;
    }
    NativeMemoryResult Write(u64 address, u32 value, u32 type) const {
        const NativePhysicalSpan span{address, sizeof(value), type};
        return WriteNativePhysical(*window, &span, 1, &value, sizeof(value), guest_cr0);
    }
    NativeMemoryResult Read(u64 address, u32& value, u32 type) const {
        const NativePhysicalSpan span{address, sizeof(value), type};
        return ReadNativePhysical(*window, &span, 1, &value, sizeof(value), guest_cr0);
    }
};

}  // namespace

bool CommitNativeVmxAbort02(VcpuContext& vcpu, knhv::NativeMsrListKind kind) {
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr ||
        (kind != knhv::NativeMsrListKind::ExitStore && kind != knhv::NativeMsrListKind::ExitLoad)) return false;
    auto& entry = *vcpu.NativeEntry;
    const auto input = Input(vcpu, kind);
    Access access{vcpu, input};
    const auto* memory = g_native_host_memory;
    const u32 cpu = input.expected.cpu;
    if (memory != nullptr && memory->ready == 1 && cpu < memory->cpu_count) access.window = memory->windows[cpu];
    bool cr0 = false;
    if (kind == knhv::NativeMsrListKind::ExitStore)
        cr0 = entry.exit_capture.guest.Get(knhv::kVmcsFieldGuestCr0, access.guest_cr0);
    else {
        access.guest_cr0 = entry.host_runtime01.cr0;
        cr0 = (access.guest_cr0 & (1ULL << 31)) != 0;
    }
    if (!cr0 || !knhv::CommitNativeVmxAbort(access, input, entry.vmx_abort)) {
        entry.coordinator.quarantined = true;
        return false;
    }
    vcpu.LastExitReasonRaw = entry.vmx_abort.raw_exit_reason;
    vcpu.LastExitReasonBasic = entry.vmx_abort.raw_exit_reason & 0xFFFFU;
    vcpu.LastExitEntryFailure = entry.vmx_abort.entry_failure ? 1U : 0U;
    InterlockedExchange(&vcpu.NestedLastStatus, static_cast<LONG>(knhv::HvStatus::RecoveryRequired));
    InterlockedExchange(&vcpu.NestedLastAction, static_cast<LONG>(knhv::NestedAction::QuarantineSession));
    MemoryBarrier();
    return true;
}

knhv::NativeVmEntryControl* PrepareVmxAbortPark(VcpuContext& vcpu, GuestContext& context) {
    if (vcpu.NativeEntry == nullptr || context.HaltVm != 1 || context.AbortVm != 0 ||
        vcpu.NativeEntry->vmx_abort.status != knhv::NativeVmxAbortStatus::Shutdown) return nullptr;
    const auto input = Input(vcpu, vcpu.NativeEntry->vmx_abort.failure.access.kind);
    u64 current = 0;
    if (!Owned(vcpu, input, true) || !VmxOk(HvVmPtrSt(&current)) || current != vcpu.NativeVmcs02Phys ||
        !Owned(vcpu, input, true)) return nullptr;
    InterlockedExchange(&vcpu.LaunchStage, LaunchStageParked);
    InterlockedExchange(&vcpu.State, VcpuParked);
    MemoryBarrier();
    return input.control;
}

}  // namespace knhv_native

extern "C" knhv::NativeVmEntryControl* PrepareNativeVmxAbortPark(GuestContext* context) {
    const u32 cpu = CurrentProcessorIndex();
    if (context == nullptr || g_VcpuData == nullptr || cpu >= g_ProcessorCount) return nullptr;
    return knhv_native::PrepareVmxAbortPark(g_VcpuData[cpu], *context);
}
