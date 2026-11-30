#include "nested_vmx_internal.h"
#include "native_host_memory_internal.h"
#include "knhv_native_msr_store_memory.h"

namespace knhv_native {
namespace {
using namespace knhv;

NativeMsrLiveIdentity CurrentSource(const VcpuContext& vcpu) {
    const auto& entry = *vcpu.NativeEntry;
    return {vcpu.NestedCapabilitySample.generation, entry.coordinator.epoch, entry.ticket.sequence,
        entry.live02_serial, vcpu.NativeVmcs02Phys, vcpu.NestedCapabilitySample.logical_index,
        entry.coordinator.generation, NativeMsrLiveOrigin::Normal02};
}

bool CapturedSource(const VcpuContext& vcpu) {
    const auto& entry = *vcpu.NativeEntry;
    const auto& source = entry.exit_load_source;
    const auto& host = entry.host_capabilities;
    return HasNativeVmxMsrData(vcpu) && IsNativeExitMsrCaptureVerified(vcpu) && host.ready && host.generation == source.capability_generation &&
        host.logical_index == source.cpu && MatchNativeMsrLiveIdentity(source, CurrentSource(vcpu)) &&
        entry.exit_capture.Succeeded() &&
        entry.exit_capture.entry_failure == ((entry.exit_capture.raw_reason & 0x80000000U) != 0) &&
        IsNativeMsrHostSource(entry.exit_assembly, source, entry.exit_capture.entry_failure) &&
        entry.exit_load_target == vcpu.VmcsPhys && entry.reflection.Succeeded();
}

struct LoadAccess {
    VcpuContext& vcpu;
    HostWindow* window = nullptr;

    bool Identity() const {
        if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr) return false;
        const auto& entry = *vcpu.NativeEntry;
        const auto& owner = entry.coordinator;
        const auto* control = NativeEntryControl(vcpu);
        u64 current = 0;
        const bool store = entry.exit_capture.entry_failure ||
            (entry.exit_store.status == NativeMsrTransferStatus::Success &&
             MatchNativeMsrLiveIdentity(entry.exit_store_source, entry.exit_load_source));
        return CapturedSource(vcpu) && store && owner.vcpu == vcpu.NestedState &&
            owner.logical_index == entry.exit_load_source.cpu && ValidatePreparedNestedEntry(owner, entry.ticket) &&
            entry.vmcs02_active && entry.continuation_valid && entry.programming.Succeeded() && !entry.memory.active &&
            entry.physical_launched == !entry.exit_capture.entry_failure && vcpu.NativeVmcs02Verified == 1 &&
            control != nullptr && control->phase == NativeVmEntryPhase::Pending02 &&
            control->original_vmcs == entry.exit_load_target && control->sequence == entry.ticket.sequence &&
            IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.NativeVmcs02Phys) &&
            VmxOk(HvVmPtrSt(&current)) && current == vcpu.NativeVmcs02Phys;
    }
    NativeMemoryStatus Prepare(u64 address, u32 length, NativeMemoryAccess mode, u32& type) const {
        MemoryBarrier();
        const auto& entry = *vcpu.NativeEntry;
        const auto* memory = g_native_host_memory;
        const u32 cpu = entry.exit_load_source.cpu;
        if (!Identity() || mode != NativeMemoryAccess::Read || entry.host_runtime01.status != NativeMsrHostStatus::Loading ||
            !IsNativeMsrExitLoadRead(entry.plan02.msr_lists.ranges[2], entry.exit_load, address, length) ||
            memory == nullptr || memory->ready != 1 || cpu >= memory->cpu_count || window == nullptr ||
            memory->windows[cpu] != window || window->vcpu != &vcpu || window->cpu != cpu ||
            window->ready != 1 || window->probe_status != 2) return NativeMemoryStatus::HostFailure;
        const auto checked = CheckNativePhysicalContext(*window, entry.host_runtime01.cr0);
        if (checked != NativeMemoryStatus::Success) return checked;
        const auto cache = SelectNativeMsrListMemoryType(vcpu.NestedCapabilitySample.vmx_basic, window->host_pat, type);
        if (cache != NativeMemoryStatus::Success) return cache;
        return Identity() ? NativeMemoryStatus::Success : NativeMemoryStatus::HostFailure;
    }
    NativeMemoryResult Read(u64 address, NativeMsrListEntry& output, u32 type) const {
        const NativePhysicalSpan span{address, sizeof(output), type};
        return ReadNativePhysical(*window, &span, 1, &output, sizeof(output), vcpu.NativeEntry->host_runtime01.cr0);
    }
    static NativeMemoryResult Read(void* opaque, u64 address, void* output, u32 length) {
        if (output == nullptr || length != sizeof(NativeMsrListEntry)) return {NativeMemoryStatus::InvalidRange, 0};
        return ReadNativeMsrListEntry(*static_cast<LoadAccess*>(opaque), address, *static_cast<NativeMsrListEntry*>(output));
    }
    static NativeMsrValueStatus WriteMsr(void* opaque, u32 msr, u64 value) {
        auto& access = *static_cast<LoadAccess*>(opaque);
        MemoryBarrier();
        if (!access.Identity()) return NativeMsrValueStatus::BackendFailure;
        auto& entry = *access.vcpu.NativeEntry;
        const auto& state = entry.exit_load;
        const auto& journal = state.access;
        const auto& range = entry.plan02.msr_lists.ranges[2];
        if (entry.host_runtime01.status != NativeMsrHostStatus::Loading || state.status != NativeMsrTransferStatus::Running ||
            !journal.in_flight || journal.kind != NativeMsrListKind::ExitLoad || journal.step != NativeMsrTransferStep::WriteMsr ||
            journal.index != state.completed_entries || journal.index >= range.count || journal.requested != 0 ||
            journal.address != range.address + static_cast<u64>(journal.index) * 16 ||
            !state.msr_index_known || state.failure_msr != msr) return NativeMsrValueStatus::BackendFailure;
        const auto& source = entry.exit_load_source;
        const NativeMsrHostProfile profile{&entry.host_capabilities, g_GuestXssWriteMask & g_XsavesMask,
            g_XsavesEnabled && entry.host_capabilities.xss_available, HasNativeCetUserImage(access.vcpu)};
        const auto result = IsNativeVmxMsr(msr) ? QueryNativeVmxMsrTransfer(&entry.vmx_msrs,
            source.capability_generation, source.cpu, msr, true).status :
            WriteNativeMsrHostRuntime(entry.host_runtime01, source, profile, msr, value);
        return access.Identity() ? result : NativeMsrValueStatus::BackendFailure;
    }
};

bool Fail(EntryState& entry) {
    if (entry.exit_load.status == NativeMsrTransferStatus::Idle || entry.exit_load.status == NativeMsrTransferStatus::Success)
        entry.exit_load.status = NativeMsrTransferStatus::BackendFailure;
    entry.host_runtime01.status = NativeMsrHostStatus::Failed;
    entry.coordinator.quarantined = true;
    return false;
}

}  // namespace

bool PrepareNativeExitLoad01(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr) return false;
    auto& entry = *vcpu.NativeEntry;
    if (entry.exit_load.status != knhv::NativeMsrTransferStatus::Idle ||
        entry.host_runtime01.status != knhv::NativeMsrHostStatus::Idle || entry.exit_load_source.serial != 0)
        return Fail(entry);
    entry.exit_load_source = CurrentSource(vcpu);
    entry.exit_load_target = vcpu.VmcsPhys;
    LoadAccess access{vcpu};
    if (!access.Identity() || !knhv::SeedNativeMsrHostRuntime(entry.reflection.image, entry.exit_assembly,
        entry.exit_load_source, entry.exit_capture.entry_failure, entry.host_runtime01)) return Fail(entry);
    const auto* memory = g_native_host_memory;
    const u32 cpu = entry.exit_load_source.cpu;
    if (memory != nullptr && memory->ready == 1 && cpu < memory->cpu_count) access.window = memory->windows[cpu];
    knhv::NativeMsrTransferInput input{};
    input.lists = &entry.plan02.msr_lists;
    input.memory = {&access, nullptr, LoadAccess::Read, nullptr};
    input.msrs = {&access, nullptr, LoadAccess::WriteMsr};
    input.physical_bits = entry.host_capabilities.capabilities.physical_bits;
    input.vmx_basic = vcpu.NestedCapabilitySample.vmx_basic;
    input.vmx_misc = entry.host_capabilities.vmx_misc;
    input.vmx_misc_known = entry.host_capabilities.vmx_misc_known;
    if (!knhv::ExecuteNativeMsrHostLoad(access, input, entry.host_runtime01, entry.exit_load)) {
        if (entry.exit_load.status == knhv::NativeMsrTransferStatus::VirtualAbort) {
            (void)CommitNativeVmxAbort02(vcpu, knhv::NativeMsrListKind::ExitLoad);
            return false;
        }
        return Fail(entry);
    }
    if (!knhv::OverlayNativeMsrHostRuntime(entry.host_runtime01, entry.exit_load_source, entry.reflection.image) ||
        !access.Identity()) return Fail(entry);
    return true;
}

bool ApplyCapturedNativeHostMsrs01(VcpuContext& vcpu, GuestContext& context) {
    using namespace knhv;
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr) return false;
    auto& entry = *vcpu.NativeEntry;
    const auto& owner = entry.coordinator;
    const auto* control = NativeEntryControl(vcpu);
    const auto authorized = [&]() {
        u64 current = 0;
        return CapturedSource(vcpu) && !owner.quarantined && owner.vcpu == vcpu.NestedState && !owner.pending &&
            vcpu.NestedState->generation == owner.generation &&
            vcpu.NestedState->l2_running == (entry.exit_capture.entry_failure ? 0 : 1) &&
            entry.reflection_commit.step == NativeReflectionCommitStep::Context && entry.reflection_commit.model_committed &&
            entry.ticket.owner == &owner && entry.ticket.epoch == owner.epoch && entry.ticket.sequence == owner.sequence &&
            entry.ticket.logical_index == owner.logical_index && entry.exit_load.status == NativeMsrTransferStatus::Success &&
            entry.host_runtime01.entry_failure == entry.exit_capture.entry_failure && control != nullptr &&
            control->phase == NativeVmEntryPhase::Pending02 && control->sequence == entry.ticket.sequence &&
            control->original_vmcs == entry.exit_load_target &&
            IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.NativeVmcs02Phys) &&
            VmxOk(HvVmPtrSt(&current)) && current == entry.exit_load_target;
    };
    if (!authorized()) return false;
    struct AuxAccess {
        const decltype(authorized)& source;
        bool Identity() const { return source(); }
        bool ReadAux(u64& value) const { return HvRootReadMsr(kNativeTscAuxMsr, &value); }
        bool WriteAux(u64 value) const { return HvRootWriteTscAux(value); }
    } access{authorized};
    if (!CommitNativeHostTscAux(access, entry.host_runtime01, CurrentSource(vcpu), entry.tsc_aux_commit)) return false;
    return ApplyNativeMsrHostContext(entry.host_runtime01, CurrentSource(vcpu), context) &&
        ApplyNativeCetUserContext(vcpu, context, entry.host_runtime01, CurrentSource(vcpu));
}

}  // namespace knhv_native
