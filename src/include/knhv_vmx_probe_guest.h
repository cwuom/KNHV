#pragma once

#include "knhv_guest_memory.h"
#include "knhv_vmx_probe_ept.h"

namespace knhv {

constexpr u32 kVmxProbePayloadPageCount = kVmxProbeGuestPageCount - kVmxProbeGuestTablePages;
constexpr u64 VmxProbeGuestPageGpa(u32 page) {
    return (static_cast<u64>(page) + 1U) * kEptPageSize;
}
constexpr u64 kVmxProbeCodeGpa = VmxProbeGuestPageGpa(0);
constexpr u64 kVmxProbeStackGpa = VmxProbeGuestPageGpa(1);
constexpr u64 kVmxProbeResultGpa = VmxProbeGuestPageGpa(2);
constexpr u64 kVmxProbeGuestTableBase = VmxProbeGuestPageGpa(kVmxProbePayloadPageCount);
constexpr VmxProbePageRole kVmxProbeGuestPageRoles[kVmxProbeGuestPageCount] = {
    VmxProbePageRole::Code, VmxProbePageRole::Stack, VmxProbePageRole::Result,
    VmxProbePageRole::GuestTable, VmxProbePageRole::GuestTable,
    VmxProbePageRole::GuestTable, VmxProbePageRole::GuestTable,
};

struct VmxProbeGuestPageTables {
    u64 entries[kVmxProbeGuestTablePages][kVmxProbeEptEntriesPerTable];
};

// the address space describes the software walk of a private supervisor probe
GuestAddressSpace PrepareVmxProbeGuestTables(VmxProbeGuestPageTables& tables);

bool VerifyVmxProbeGuestTranslations(const GuestAddressSpace& space,
                                     const VmxProbeGuestPageTables& tables);

// readback only visits registered EPT control frames and resolved guest-table frames
// the owner keeps those pages and the expected guest tables stable during verification
// resident entries may add accessed bits and dirty bits for writable leaves
bool VerifyVmxProbeCombinedTranslations(const GuestAddressSpace& space,
                                        const VmxProbeGuestPageTables& tables,
                                        const VmxProbePageInventory& inventory,
                                        const EptpConfig& eptp, u32 physical_bits,
                                        const Ept12Memory& readback);

}  // namespace knhv
