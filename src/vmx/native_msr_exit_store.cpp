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

struct StoreAccess {
    VcpuContext& vcpu;
    const GuestContext& context;
    u64 guest_cr0 = 0;
    HostWindow* window = nullptr;

    bool Identity() const {
        const auto* state = vcpu.NativeEntry;
        if (state == nullptr || vcpu.NestedState == nullptr) return false;
        const auto& entry = *state;
        const auto& owner = entry.coordinator;
        const auto* control = NativeEntryControl(vcpu);
        const auto& source = entry.exit_store_source;
        const auto& host = entry.host_capabilities;
        const NativeVmexitCapture* reflection_capture = nullptr;
        u64 current = 0, bitmap = 0;
        return HasNativeVmxMsrData(vcpu) && IsNativeExitMsrCaptureVerified(vcpu) && owner.vcpu == vcpu.NestedState &&
            owner.logical_index == source.cpu && ValidatePreparedNestedEntry(owner, entry.ticket) &&
            entry.vmcs02_active && entry.continuation_valid && entry.physical_launched &&
            entry.programming.Succeeded() && !entry.memory.active && vcpu.NativeVmcs02Verified == 1 &&
            entry.exit_capture.Succeeded() && !entry.exit_capture.entry_failure &&
            (entry.exit_capture.raw_reason & 0x80000000U) == 0 &&
            host.ready && host.generation == source.capability_generation && host.logical_index == source.cpu &&
            control != nullptr && control->phase == NativeVmEntryPhase::Pending02 &&
            control->original_vmcs == vcpu.VmcsPhys && control->sequence == entry.ticket.sequence &&
            IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.NativeVmcs02Phys) &&
            VmxOk(HvVmPtrSt(&current)) && current == vcpu.NativeVmcs02Phys &&
            ReadNativeMsrLive(entry.live02, source, 0xC0000100U).status == NativeMsrValueStatus::Success &&
            ReadNativeMsrLive(entry.live02, CurrentSource(vcpu), 0xC0000100U).status == NativeMsrValueStatus::Success &&
            ReadVmcs12Image(const_cast<NestedVmcs12*>(&owner.frozen), kVmcsFieldExceptionBitmap, bitmap) &&
            SelectNativeReflectionCapture(vcpu, reflection_capture) &&
            ClassifyNativeReflectionExit(*reflection_capture, entry.plan02, entry.msr_bitmap12, bitmap, context.Rcx) ==
                NativeReflectionOwner::L1;
    }
    NativeMemoryStatus Prepare(u64 address, u32 length, NativeMemoryAccess mode, u32& type) const {
        MemoryBarrier();
        const auto& entry = *vcpu.NativeEntry;
        const auto* memory = g_native_host_memory;
        const u32 cpu = entry.exit_store_source.cpu;
        if (!Identity() || !IsNativeMsrStoreAccess(entry.plan02.msr_lists.ranges[1], entry.exit_store,
            address, length, mode) || memory == nullptr || memory->ready != 1 || cpu >= memory->cpu_count ||
            window == nullptr || memory->windows[cpu] != window || window->vcpu != &vcpu ||
            window->cpu != cpu || window->ready != 1 || window->probe_status != 2) return NativeMemoryStatus::HostFailure;
        const auto checked = CheckNativePhysicalContext(*window, guest_cr0);
        if (checked != NativeMemoryStatus::Success) return checked;
        const auto cache = SelectNativeMsrListMemoryType(vcpu.NestedCapabilitySample.vmx_basic, window->host_pat, type);
        if (cache != NativeMemoryStatus::Success) return cache;
        return Identity() ? NativeMemoryStatus::Success : NativeMemoryStatus::HostFailure;
    }
    NativeMemoryResult Read(u64 address, NativeMsrListEntry& output, u32 type) const {
        const NativePhysicalSpan span{address, sizeof(output), type};
        return ReadNativePhysical(*window, &span, 1, &output, sizeof(output), guest_cr0);
    }
    NativeMemoryResult Write(u64 address, u64 value, u32 type) const {
        const NativePhysicalSpan span{address, sizeof(value), type};
        return WriteNativePhysical(*window, &span, 1, &value, sizeof(value), guest_cr0);
    }
    static NativeMemoryResult Read(void* opaque, u64 address, void* output, u32 length) {
        if (output == nullptr || length != sizeof(NativeMsrListEntry)) return {NativeMemoryStatus::InvalidRange, 0};
        return ReadNativeMsrStoreEntry(*static_cast<StoreAccess*>(opaque), address, *static_cast<NativeMsrListEntry*>(output));
    }
    static NativeMemoryResult Write(void* opaque, u64 address, const void* value, u32 length) {
        if (value == nullptr || length != sizeof(u64)) return {NativeMemoryStatus::InvalidRange, 0};
        return WriteNativeMsrStoreValue(*static_cast<StoreAccess*>(opaque), address, *static_cast<const u64*>(value));
    }
    static NativeMsrValueResult ReadMsr(void* opaque, u32 msr) {
        auto& access = *static_cast<StoreAccess*>(opaque);
        MemoryBarrier();
        if (!access.Identity()) return {};
        const auto& entry = *access.vcpu.NativeEntry;
        const auto& state = entry.exit_store;
        const auto& journal = state.access;
        const auto& range = entry.plan02.msr_lists.ranges[1];
        if (state.status != NativeMsrTransferStatus::Running || !journal.in_flight ||
            journal.kind != NativeMsrListKind::ExitStore || journal.step != NativeMsrTransferStep::ReadMsr ||
            journal.index != state.completed_entries || journal.index >= range.count || journal.requested != 0 ||
            journal.address != range.address + static_cast<u64>(journal.index) * 16 ||
            !state.msr_index_known || state.failure_msr != msr) return {};
        const auto& source = entry.exit_store_source;
        if (msr == kNativeTscAuxMsr && !entry.host_capabilities.tsc_aux_available)
            return {NativeMsrValueStatus::Unsupported, 0};
        const auto& cet = entry.host_capabilities.capabilities;
        if ((msr == 0x6A0 && !cet.cet_ss && !cet.cet_ibt) || (msr == 0x6A7 && !cet.cet_ss))
            return access.Identity() ? NativeMsrValueResult{NativeMsrValueStatus::GuestGp, 0} : NativeMsrValueResult{};
        const auto result = IsNativeVmxMsr(msr) ? QueryNativeVmxMsrTransfer(&entry.vmx_msrs,
            source.capability_generation, source.cpu, msr, false) : ReadNativeMsrLive(entry.live02, source, msr);
        return access.Identity() ? result : NativeMsrValueResult{};
    }
};

bool Fail(EntryState& entry) {
    if (entry.exit_store.status == NativeMsrTransferStatus::Idle)
        entry.exit_store.status = NativeMsrTransferStatus::BackendFailure;
    entry.coordinator.quarantined = true;
    return false;
}

}  // namespace

bool ExecuteNativeExitStore02(VcpuContext& vcpu, const GuestContext& context) {
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr) return false;
    auto& entry = *vcpu.NativeEntry;
    if (entry.exit_store.status != NativeMsrTransferStatus::Idle || entry.exit_store_source.serial != 0) return Fail(entry);
    entry.exit_store_source = CurrentSource(vcpu);
    StoreAccess access{vcpu, context};
    if (!access.Identity() || !entry.exit_capture.guest.Get(kVmcsFieldGuestCr0, access.guest_cr0)) return Fail(entry);
    const auto* memory = g_native_host_memory;
    const u32 cpu = entry.exit_store_source.cpu;
    if (memory != nullptr && memory->ready == 1 && cpu < memory->cpu_count) access.window = memory->windows[cpu];
    NativeMsrTransferInput input{};
    input.lists = &entry.plan02.msr_lists;
    input.memory = {&access, nullptr, StoreAccess::Read, StoreAccess::Write};
    input.msrs = {&access, StoreAccess::ReadMsr, nullptr};
    input.physical_bits = entry.host_capabilities.capabilities.physical_bits;
    input.vmx_basic = vcpu.NestedCapabilitySample.vmx_basic;
    input.vmx_misc = entry.host_capabilities.vmx_misc;
    input.vmx_misc_known = entry.host_capabilities.vmx_misc_known;
    if (!ExecuteNativeMsrStorePhase(access, input, entry.exit_store)) {
        if (entry.exit_store.status == NativeMsrTransferStatus::VirtualAbort) {
            (void)CommitNativeVmxAbort02(vcpu, NativeMsrListKind::ExitStore);
            return false;
        }
        return Fail(entry);
    }
    return true;
}

}  // namespace knhv_native
