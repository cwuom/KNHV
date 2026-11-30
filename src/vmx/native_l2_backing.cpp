#include "native_l2_probe_internal.h"

namespace {

bool CaptureHost(knhv::NativeL2Probe& owner) {
    constexpr u32 fields[] = {
        HOST_ES_SELECTOR, HOST_CS_SELECTOR, HOST_SS_SELECTOR, HOST_DS_SELECTOR,
        HOST_FS_SELECTOR, HOST_GS_SELECTOR, HOST_TR_SELECTOR, HOST_PAT, HOST_EFER,
        HOST_IA32_SYSENTER_CS, HOST_CR0, HOST_CR3, HOST_CR4, HOST_FS_BASE, HOST_GS_BASE,
        HOST_TR_BASE, HOST_GDTR_BASE, HOST_IDTR_BASE, HOST_IA32_SYSENTER_ESP,
        HOST_IA32_SYSENTER_EIP, HOST_RSP, HOST_RIP
    };
    for (const auto field : fields) {
        u64 value = 0;
        if (!VmxOk(HvVmReadChecked(field, &value))) return false;
        owner.host[owner.host_count++] = {field, value};
    }
    u64 exitControls = 0;
    if (!VmxOk(HvVmReadChecked(CONTROL_VM_EXIT_CONTROLS, &exitControls))) return false;
    if ((exitControls & VM_EXIT_LOAD_CET_STATE) != 0) {
        if ((owner.observation.sample.exit_controls.allowed_one & VM_EXIT_LOAD_CET_STATE) == 0) {
            return false;
        }
        owner.controls.controls.exit_controls |= VM_EXIT_LOAD_CET_STATE;
        constexpr u32 cetFields[] = {HOST_S_CET, HOST_SSP, HOST_INTR_SSP_TABLE};
        for (const auto field : cetFields) {
            u64 value = 0;
            if (!VmxOk(HvVmReadChecked(field, &value))) return false;
            owner.host[owner.host_count++] = {field, value};
        }
    }
    return true;
}

bool RegisterPages(VcpuContext& vcpu, knhv::NativeL2Probe& owner) {
    using namespace knhv;
    owner.inventory.identity = owner.request.identity;
    constexpr u32 count = kVmxProbeGuestPageCount + kVmxProbeEptTableCount;
    for (u32 index = 0; index < count; ++index) {
        const u64 frame = owner.resident_frames[index];
        if (frame == 0 || (frame & (PAGE_SIZE - 1)) != 0 ||
            (frame >> owner.observation.address.physical_bits) != 0 ||
            frame == vcpu.VmxOnPhys || frame == vcpu.VmcsPhys ||
            frame == vcpu.NativeVmcs02Phys || frame == vcpu.MsrBitmapPhys) return false;
        for (u32 previous = 0; previous < index; ++previous) {
            if (owner.inventory.pages[previous].backing_physical == frame) return false;
        }
        const bool guest = index < kVmxProbeGuestPageCount;
        owner.inventory.pages[index] = {
            guest ? VmxProbeGuestPageGpa(index) : 0, frame,
            guest ? kVmxProbeGuestPageRoles[index] : VmxProbePageRole::Control};
        if (!guest) owner.frames.physical[index - kVmxProbeGuestPageCount] = frame;
    }
    owner.inventory.count = count;
    return true;
}

bool PrepareIdt(VcpuContext& vcpu, knhv::NativeL2Probe& owner) {
    if (vcpu.VmxHostIdt == nullptr) return false;
    RtlCopyMemory(owner.private_idt, vcpu.VmxHostIdt, PAGE_SIZE);
    auto& gate = reinterpret_cast<HvIdtGate64*>(owner.private_idt)[2];
    const u64 handler = reinterpret_cast<u64>(&knhv::HvNativeL2RootNmiAbort);
    gate.OffsetLow = static_cast<u16>(handler);
    gate.OffsetMiddle = static_cast<u16>(handler >> 16);
    gate.OffsetHigh = static_cast<u32>(handler >> 32);
    gate.Selector = GetCs();
    gate.Ist = 0;
    gate.TypeAttributes = 0x8E;
    gate.Reserved = 0;
    const u16 limit = PAGE_SIZE - 1;
    const u64 base = reinterpret_cast<u64>(owner.private_idt);
    RtlCopyMemory(owner.transition.probe_idtr, &limit, sizeof(limit));
    RtlCopyMemory(owner.transition.probe_idtr + sizeof(limit), &base, sizeof(base));
    for (u32 index = 0; index < owner.host_count; ++index) {
        if (owner.host[index].field == HOST_IDTR_BASE) owner.host[index].value = base;
    }
    return true;
}

}  // namespace

bool AllocateNativeL2Probe(VcpuContext& vcpu) {
    if constexpr (KNHV_RUN_NATIVE_L2_PROBE) {
        void* storage = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(knhv::NativeL2Probe), TAG_HV00);
        if (storage == nullptr) return false;
        vcpu.NativeL2 = new (storage) knhv::NativeL2Probe{};
        auto* base = static_cast<u8*>(storage);
        for (u32 index = 0; index < knhv::kVmxProbeGuestPageCount + knhv::kVmxProbeEptTableCount; ++index) {
            vcpu.NativeL2->resident_frames[index] = static_cast<u64>(
                MmGetPhysicalAddress(base + index * PAGE_SIZE).QuadPart);
        }
    }
    return true;
}

bool CanReleaseNativeL2Probe(const VcpuContext& vcpu) {
    auto* owner = vcpu.NativeL2;
    return owner == nullptr || (owner->safe_to_release &&
        InterlockedCompareExchange(&owner->active_entries, 0, 0) == 0 &&
        InterlockedCompareExchange(const_cast<volatile LONG*>(&vcpu.NativeL2NmiPending), 0, 0) == 0);
}

void ReleaseNativeL2Probe(VcpuContext& vcpu) {
    if (vcpu.NativeL2 == nullptr) return;
    if (!CanReleaseNativeL2Probe(vcpu)) HvFailVmcsClear();
    vcpu.NativeL2->~NativeL2Probe();
    ExFreePoolWithTag(vcpu.NativeL2, TAG_HV00);
    vcpu.NativeL2 = nullptr;
}

namespace knhv {

bool ReadNativeL2Backing(void* context, u64 physical, void* destination, u32 length) {
    if (context == nullptr || destination == nullptr || length != sizeof(u64) ||
        (physical & 7U) != 0) return false;
    const auto& owner = *static_cast<const NativeL2Probe*>(context);
    if (owner.inventory.count > kVmxProbePageLimit) return false;
    const u64 frame = physical & ~u64{PAGE_SIZE - 1};
    const u64 offset = physical & (PAGE_SIZE - 1);
    for (u32 index = 0; index < owner.inventory.count; ++index) {
        const auto& page = owner.inventory.pages[index];
        if (page.backing_physical != frame ||
            (page.role != VmxProbePageRole::Control && page.role != VmxProbePageRole::GuestTable)) {
            continue;
        }
        const auto* base = reinterpret_cast<const u8*>(&owner);
        RtlCopyMemory(destination, base + index * PAGE_SIZE + offset, length);
        return true;
    }
    return false;
}

const VmxProbePayloadPage* LookupNativeL2Payload(void* context, u64 frame) {
    if (context == nullptr || frame == 0) return nullptr;
    const auto& owner = *static_cast<const NativeL2Probe*>(context);
    if (owner.inventory.count != kVmxProbeGuestPageCount + kVmxProbeEptTableCount) return nullptr;
    constexpr u32 payloadIndexes[] = {0, 2};
    for (const u32 index : payloadIndexes) {
        if (owner.inventory.pages[index].backing_physical == frame) return &owner.payload[index];
    }
    return nullptr;
}

bool PrepareNativeL2Backing(VcpuContext& vcpu, NativeL2Probe& owner, u32 cpu) {
    if (vcpu.NativeVmcs02Virt == nullptr || owner.host_count != 0 || !owner.safe_to_release ||
        InterlockedCompareExchange(&owner.active_entries, 0, 0) != 0 ||
        InterlockedCompareExchange(&vcpu.NativeVmcs02Verified, 0, 0) != 1) return false;
    owner.observation = {vcpu.NestedCapabilitySample, vcpu.NestedProbeTimerCapability,
                         vcpu.NestedProbeAddressSample};
    const u64 generation = owner.observation.sample.generation;
    const VmxProbeEptIdentity identity{{static_cast<u64>(cpu) + 1, 1, 0}, generation, cpu};
    if (ClassifyVmxProbeCapabilityGaps(owner.observation.sample, owner.observation.timer,
            owner.observation.address, generation, cpu) != 0 ||
        !BuildVmxProbeControlPlan(owner.observation.sample, generation, cpu, owner.controls)) return false;
    owner.request = {identity, 1, static_cast<u32>(generation ^ cpu ^ 0x4C325052U), 0, 0, generation};
    if (owner.request.ticket == 0) owner.request.ticket = 1;
    if (!RegisterPages(vcpu, owner) || !CaptureHost(owner)) return false;
    u64 pat = 0;
    if (!VmxOk(HvVmReadChecked(HOST_PAT, &pat))) return false;
    auto space = PrepareVmxProbeGuestTables(owner.guest_tables);
    space.max_physical_address_bits = owner.observation.address.physical_bits;
    if (!BuildNativeL2GuestPlan(owner.observation, identity, space, owner.guest_tables,
            kNativeL2LaunchRip, pat, owner.guest) ||
        !PrepareVmxProbePayload(owner.request.ticket, owner.payload[0], owner.payload[2])) return false;
    const EptpConfig eptp{sizeof(EptpConfig), kAbiVersion, owner.frames.physical[0],
        kEptMemoryTypeWb, 4, 0, 0, generation};
    if (!BuildVmxProbeEptImage(owner.inventory, identity, eptp, space.max_physical_address_bits,
                              owner.frames, owner.image)) return false;
    RtlCopyMemory(owner.ept_tables, owner.image.entries, sizeof(owner.ept_tables));
    owner.binding = {identity, 1, vcpu.NativeVmcs02Phys, owner.image.ept_pointer};
    if (!PrepareIdt(vcpu, owner)) return false;
    auto& vmcsPage = *static_cast<VmxProbeVmcsPage*>(vcpu.NativeVmcs02Virt);
    // the earlier state check released this page and proved VMCS01 current
    if (!PrepareVmxProbeVmcsPage(owner.observation, owner.inventory, owner.binding.vmcs_frame,
                                  vmcsPage)) return false;
    owner.request.start_tsc = __rdtsc();
    owner.request.deadline_tsc = owner.request.start_tsc + (1ULL << 28);
    return owner.request.deadline_tsc > owner.request.start_tsc;
}

}  // namespace knhv
