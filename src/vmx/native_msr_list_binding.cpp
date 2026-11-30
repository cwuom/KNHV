#include "nested_vmx_internal.h"
#include "native_host_memory_internal.h"
#include "knhv_native_msr_store_memory.h"

namespace knhv_native {
namespace {

struct CandidateAccess {
    VcpuContext& vcpu;
    const knhv::NestedVmcs12& candidate;
    HostWindow& window;
    u64 guest_cr0;

    bool Identity() const {
        const auto* memory = g_native_host_memory;
        const auto* entry = vcpu.NativeEntry;
        if (entry == nullptr || vcpu.NestedState == nullptr || memory == nullptr) return false;
        const auto& identity = entry->msr_identity;
        const auto& owner = entry->coordinator;
        const auto& sample = vcpu.NestedCapabilitySample;
        const auto& host = entry->host_capabilities;
        u64 current = 0;
        return HasNativeVmxMsrData(vcpu) && ReadNativeRoot01Current(vcpu, current) &&
            owner.vcpu == vcpu.NestedState && owner.logical_index == identity.cpu &&
            owner.epoch == identity.epoch && owner.sequence == identity.sequence &&
            sample.generation == identity.capability_generation && sample.logical_index == identity.cpu &&
            vcpu.NestedState->generation == identity.model_generation && candidate.region_gpa == identity.region_gpa &&
            knhv::nested_internal::CurrentVmcs(vcpu.NestedState) == &candidate &&
            host.ready && host.generation == identity.capability_generation && host.logical_index == identity.cpu &&
            memory->ready == 1 && identity.cpu < memory->cpu_count && memory->windows[identity.cpu] == &window &&
            window.vcpu == &vcpu && window.ready == 1 && window.probe_status == 2;
    }
    knhv::NativeMemoryStatus Check(u64 address, u32 length, knhv::NativeMemoryAccess mode) const {
        // publish the access record before any privileged context or policy check
        MemoryBarrier();
        if (!Identity()) return knhv::NativeMemoryStatus::HostFailure;
        const auto context = CheckNativePhysicalContext(window, guest_cr0);
        if (context != knhv::NativeMemoryStatus::Success) return context;
        u32 type = 0;
        const auto cache = knhv::SelectNativeMsrListMemoryType(vcpu.NestedCapabilitySample.vmx_basic, window.host_pat, type);
        if (cache != knhv::NativeMemoryStatus::Success) return cache;
        const knhv::NativePhysicalSpan span{address, length, type};
        const auto result = ValidateNativePhysical(window, &span, 1, mode, guest_cr0);
        return Identity() ? result : knhv::NativeMemoryStatus::HostFailure;
    }
    static knhv::NativeMemoryStatus Check(void* context, u64 address, u32 length, knhv::NativeMemoryAccess mode) {
        return static_cast<CandidateAccess*>(context)->Check(address, length, mode);
    }
    knhv::NativeMemoryStatus Prepare(u64 address, u32 length, knhv::NativeMemoryAccess mode, u32& type) const {
        MemoryBarrier();
        if (!Identity() || mode != knhv::NativeMemoryAccess::Read ||
            !knhv::IsNativeEntryMsrShadowRead(vcpu.NativeEntry->entry_msr_shadow, address, length))
            return knhv::NativeMemoryStatus::HostFailure;
        const auto checked = CheckNativePhysicalContext(window, guest_cr0);
        if (checked != knhv::NativeMemoryStatus::Success) return checked;
        const auto cache = knhv::SelectNativeMsrListMemoryType(vcpu.NestedCapabilitySample.vmx_basic, window.host_pat, type);
        if (cache != knhv::NativeMemoryStatus::Success) return cache;
        return Identity() ? knhv::NativeMemoryStatus::Success : knhv::NativeMemoryStatus::HostFailure;
    }
    knhv::NativeMemoryResult Read(u64 address, knhv::NativeMsrListEntry& output, u32 type) const {
        const knhv::NativePhysicalSpan span{address, sizeof(output), type};
        return ReadNativePhysical(window, &span, 1, &output, sizeof(output), guest_cr0);
    }
    static knhv::NativeMemoryResult Read(void* opaque, u64 address, void* output, u32 length) {
        if (output == nullptr || length != sizeof(knhv::NativeMsrListEntry)) return {knhv::NativeMemoryStatus::InvalidRange, 0};
        return knhv::ReadNativeMsrListEntry(*static_cast<CandidateAccess*>(opaque), address,
            *static_cast<knhv::NativeMsrListEntry*>(output));
    }
    static bool Identity(void* opaque) { return static_cast<CandidateAccess*>(opaque)->Identity(); }
};

knhv::NativeVmcs02Status Fail(EntryState& entry, knhv::NativeMemoryStatus status) {
    entry.msr_preflight.status = knhv::NativeMsrTransferStatus::BackendFailure;
    entry.msr_preflight.access.memory_status = status;
    entry.msr_preflight.access.in_flight = false;
    return status == knhv::NativeMemoryStatus::UnsupportedCache ?
        knhv::NativeVmcs02Status::UnsupportedControl : knhv::NativeVmcs02Status::InvalidBinding;
}

}  // namespace

knhv::NativeVmcs02Status PreflightNativeMsrListCandidate(VcpuContext& vcpu, const knhv::NestedVmcs12& candidate) {
    using namespace knhv;
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr) return NativeVmcs02Status::InvalidBinding;
    auto& entry = *vcpu.NativeEntry;
    if (entry.msr_preflight.status != NativeMsrTransferStatus::Idle) return NativeVmcs02Status::InvalidBinding;
    const u32 cpu = vcpu.NestedCapabilitySample.logical_index;
    entry.msr_identity = {vcpu.NestedCapabilitySample.generation, entry.coordinator.epoch,
        entry.coordinator.sequence, candidate.region_gpa, cpu, vcpu.NestedState->generation};
    auto* memory = g_native_host_memory;
    u64 cr0 = 0;
    if (memory == nullptr || memory->ready != 1 || cpu >= memory->cpu_count || memory->windows[cpu] == nullptr ||
        !entry.source01.Get(kVmcsFieldGuestCr0, cr0)) return Fail(entry, NativeMemoryStatus::HostFailure);
    CandidateAccess access{vcpu, candidate, *memory->windows[cpu], cr0};
    NativeMsrTransferInput input{};
    input.lists = &entry.plan02.msr_lists;
    input.memory = {&access, CandidateAccess::Check, nullptr, nullptr};
    input.physical_bits = entry.host_capabilities.capabilities.physical_bits;
    input.vmx_basic = vcpu.NestedCapabilitySample.vmx_basic;
    input.vmx_misc = entry.host_capabilities.vmx_misc;
    input.vmx_misc_known = entry.host_capabilities.vmx_misc_known;
    if (!PreflightNativeMsrLists(input, entry.msr_preflight)) {
        if (entry.msr_preflight.status == NativeMsrTransferStatus::BackendFailure)
            return Fail(entry, entry.msr_preflight.access.memory_status);
        return NativeVmcs02Status::InvalidBinding;
    }
    if (!access.Identity()) return Fail(entry, NativeMemoryStatus::HostFailure);
    return NativeVmcs02Status::Success;
}

knhv::NativeVmcs02Status PrepareNativeEntryMsrShadowCandidate(VcpuContext& vcpu, const knhv::NestedVmcs12& candidate) {
    using namespace knhv;
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr) return NativeVmcs02Status::InvalidBinding;
    auto& entry = *vcpu.NativeEntry;
    if (entry.entry_msr_shadow.status != NativeMsrShadowStatus::Idle ||
        entry.msr_preflight.status != NativeMsrTransferStatus::Success) return NativeVmcs02Status::InvalidBinding;
    auto* memory = g_native_host_memory;
    const u32 cpu = entry.msr_identity.cpu;
    u64 cr0 = 0, exit = 0;
    if (memory == nullptr || memory->ready != 1 || cpu >= memory->cpu_count || memory->windows[cpu] == nullptr ||
        !entry.source01.Get(kVmcsFieldGuestCr0, cr0) || !entry.source01.Get(kVmcsFieldExitControls, exit))
        return NativeVmcs02Status::InvalidBinding;
    CandidateAccess access{vcpu, candidate, *memory->windows[cpu], cr0};
    const auto& source = entry.msr_identity;
    NativeEntryMsrShadowInput input{};
    input.lists = &entry.plan02.msr_lists;
    input.source = {source.capability_generation, source.epoch, source.sequence, source.region_gpa, source.cpu, source.model_generation};
    input.policy = {&entry.host_capabilities, &entry.vmx_msrs, g_GuestXssWriteMask & g_XsavesMask,
        g_XsavesEnabled && entry.host_capabilities.xss_available, (exit & ((1U << 19) | (1U << 21))) == ((1U << 19) | (1U << 21)),
        HasNativeCetUserImage(vcpu)};
    input.destination = entry.entry_msr_shadow_buffer;
    input.physical = entry.entry_msr_shadow_frame;
    input.capacity = kNativeEntryMsrShadowCapacity;
    input.physical_bits = entry.host_capabilities.capabilities.physical_bits;
    input.vmx_basic = vcpu.NestedCapabilitySample.vmx_basic;
    input.vmx_misc = entry.host_capabilities.vmx_misc;
    input.vmx_misc_known = entry.host_capabilities.vmx_misc_known;
    input.memory = {&access, nullptr, CandidateAccess::Read, nullptr};
    input.owner = &access;
    input.identity = CandidateAccess::Identity;
    if (!PrepareNativeEntryMsrShadow(input, entry.entry_msr_shadow))
        return entry.entry_msr_shadow.status == NativeMsrShadowStatus::Unsupported ?
            NativeVmcs02Status::UnsupportedControl : NativeVmcs02Status::InvalidBinding;
    MemoryBarrier();
    if (access.Identity()) return NativeVmcs02Status::Success;
    entry.entry_msr_shadow.status = NativeMsrShadowStatus::BackendFailure;
    entry.entry_msr_shadow.access.memory_status = NativeMemoryStatus::HostFailure;
    return NativeVmcs02Status::InvalidBinding;
}

}  // namespace knhv_native
