#pragma once

#include "vmm_internal.h"
#include "knhv_native_l2_execution.h"
#include "knhv_native_l2_guest.h"

namespace knhv {

// the first eleven pages have separate physical registrations, even when contiguous in VA
struct NativeL2Probe {
    static void* operator new(SIZE_T, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}

    VmxProbePayloadPage payload[kVmxProbePayloadPageCount]{};
    VmxProbeGuestPageTables guest_tables{};
    u64 ept_tables[kVmxProbeEptTableCount][kVmxProbeEptEntriesPerTable]{};
    u8 private_idt[kEptPageSize]{};
    VmxProbeEptImage image{};
    VmxProbePageInventory inventory{};
    u64 resident_frames[kVmxProbeGuestPageCount + kVmxProbeEptTableCount]{};
    VmxProbeEptTableFrames frames{};
    VmxProbeCapabilityObservation observation{};
    NativeL2GuestPlan guest{};
    NativeL2VmcsField host[25]{};
    u32 host_count = 0;
    VmxProbeControlPlan controls{};
    NativeL2Transition transition{};
    VmxProbeRoundTrip trial{};
    VmxProbeRoundRequest request{};
    VmxProbeHardwareBinding binding{};
    NativeL2ExecutionResult result{};
    volatile LONG active_entries = 0;
    bool safe_to_release = true;
};

static_assert(offsetof(NativeL2Probe, guest_tables) == 3 * kEptPageSize);
static_assert(offsetof(NativeL2Probe, ept_tables) == 7 * kEptPageSize);
static_assert(offsetof(NativeL2Probe, private_idt) == 11 * kEptPageSize);

bool PrepareNativeL2Backing(VcpuContext& vcpu, NativeL2Probe& owner, u32 cpu);
bool ReadNativeL2Backing(void* context, u64 physical, void* destination, u32 length);
const VmxProbePayloadPage* LookupNativeL2Payload(void* context, u64 frame);

}  // namespace knhv
