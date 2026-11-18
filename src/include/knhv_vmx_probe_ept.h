#pragma once

#include "knhv_ept.h"

namespace knhv {

constexpr u32 kVmxProbeGuestTablePages = 4U;
constexpr u32 kVmxProbeGuestPageCount = 3U + kVmxProbeGuestTablePages;
constexpr u32 kVmxProbePageLimit = 16U;

enum class VmxProbePageRole : u32 { Code, Stack, Result, GuestTable, Control };

struct VmxProbeEptIdentity {
    HvSessionKey session;
    u64 generation;
    u32 logical_index;
};

struct VmxProbeOwnedPage {
    u64 guest_physical;
    u64 backing_physical;
    VmxProbePageRole role;
};

struct VmxProbePageInventory {
    VmxProbeEptIdentity identity;
    u32 count;
    VmxProbeOwnedPage pages[kVmxProbePageLimit];
};

struct VmxProbeEptPlan {
    VmxProbeEptIdentity identity;
    EptpConfig eptp;
    u32 count;
    EptMapping mappings[kVmxProbeGuestPageCount];
};

// keep the private resident inventory stable until this preparation completes
// the hardware caller must retain those page references through exit and invalidation
bool BuildVmxProbeEptPlan(const VmxProbePageInventory& inventory,
                          const VmxProbeEptIdentity& expected,
                          const EptpConfig& eptp, u32 physical_bits,
                          VmxProbeEptPlan& plan);

}  // namespace knhv
