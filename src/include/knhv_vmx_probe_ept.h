#pragma once

#include "knhv_ept.h"

namespace knhv {

struct Ept12Memory;

constexpr u32 kVmxProbeGuestTablePages = 4U;
constexpr u32 kVmxProbeGuestPageCount = 3U + kVmxProbeGuestTablePages;
constexpr u32 kVmxProbePageLimit = 16U;
constexpr u32 kVmxProbeEptTableCount = 4U;
constexpr u32 kVmxProbeEptEntriesPerTable = kEptPageSize / sizeof(u64);

constexpr bool IsVmxProbePhysicalWidthValid(u32 bits) {
    return bits >= 32U && bits <= kEptMaxPhysicalAddressBits;
}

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

bool IsVmxProbeControlFrameRegistered(const VmxProbePageInventory& inventory, u64 frame);

struct VmxProbeEptPlan {
    VmxProbeEptIdentity identity;
    EptpConfig eptp;
    u32 count;
    EptMapping mappings[kVmxProbeGuestPageCount];
};

struct VmxProbeEptTableFrames {
    u64 physical[kVmxProbeEptTableCount];
};

struct VmxProbeEptImage {
    VmxProbeEptIdentity identity;
    VmxProbeEptTableFrames frames;
    u64 ept_pointer;
    // each row is the content for its corresponding frame
    u64 entries[kVmxProbeEptTableCount][kVmxProbeEptEntriesPerTable];
};

// valid only while the owner keeps the verified tables unchanged and resident
class VmxProbeVerifiedEpt {
public:
    VmxProbeVerifiedEpt() = default;
    u64 EptPointer() const { return ept_pointer_; }
    bool Matches(const VmxProbeEptIdentity& identity, u64 ept_pointer) const;

private:
    friend bool VerifyVmxProbeEptTableCopy(const VmxProbePageInventory& inventory,
                                          const VmxProbeEptImage& image,
                                          const VmxProbeEptTableFrames& registered_frames,
                                          u32 physical_bits, const Ept12Memory& readback,
                                          VmxProbeVerifiedEpt* verified);

    VmxProbeEptIdentity identity_ = {};
    u64 ept_pointer_ = 0;
};

// keep the private resident inventory stable until this preparation completes
// the hardware caller must retain those page references through exit and invalidation
bool BuildVmxProbeEptPlan(const VmxProbePageInventory& inventory,
                          const VmxProbeEptIdentity& expected,
                          const EptpConfig& eptp, u32 physical_bits,
                          VmxProbeEptPlan& plan);

// use a private scratch image that has not been published to a processor
// frames are supplied in root-to-leaf order and must belong to the inventory
bool BuildVmxProbeEptImage(const VmxProbePageInventory& inventory,
                           const VmxProbeEptIdentity& expected,
                           const EptpConfig& eptp, u32 physical_bits,
                           const VmxProbeEptTableFrames& frames,
                           VmxProbeEptImage& image);

// the inventory and frame registration are independent of the scratch image
bool VerifyVmxProbeEptTableCopy(const VmxProbePageInventory& inventory,
                                const VmxProbeEptImage& image,
                                const VmxProbeEptTableFrames& registered_frames,
                                u32 physical_bits, const Ept12Memory& readback,
                                VmxProbeVerifiedEpt* verified = nullptr);

}  // namespace knhv
