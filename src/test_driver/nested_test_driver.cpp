#include <ntddk.h>

#include "knhv_control_device.h"
#include "knhv_ept12_walk.h"
#include "knhv_logging.h"
#include "knhv_vmx_probe_ept.h"

namespace {

using namespace knhv;

constexpr ULONG kProbeReadbackTag = 0x5250454BU;
constexpr u32 kResidentPageCount = kVmxProbeGuestPageCount + kVmxProbeEptTableCount;
constexpr VmxProbeEptIdentity kSelfCheckIdentity{{1, 1, 0}, 1, 0};
constexpr VmxProbePageRole kPayloadRoles[kVmxProbeGuestPageCount] = {
    VmxProbePageRole::Code, VmxProbePageRole::Stack, VmxProbePageRole::Result,
    VmxProbePageRole::GuestTable, VmxProbePageRole::GuestTable,
    VmxProbePageRole::GuestTable, VmxProbePageRole::GuestTable,
};

struct ProbeSelftestStorage {
    static void* operator new(SIZE_T, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}

    UCHAR pages[kResidentPageCount][PAGE_SIZE];
    VmxProbeEptImage image;
};
static_assert(PAGE_SIZE == kEptPageSize);
static_assert(offsetof(ProbeSelftestStorage, image) == kResidentPageCount * PAGE_SIZE);

bool ReadResidentProbeEntry(void* context, u64 physical, void* destination, u32 length) {
    if (context == nullptr || destination == nullptr || length != sizeof(u64) ||
        (physical % sizeof(u64)) != 0) return false;
    const auto& storage = *static_cast<const ProbeSelftestStorage*>(context);
    for (u32 level = 0; level < kVmxProbeEptTableCount; ++level) {
        const auto base = storage.image.frames.physical[level];
        if (physical < base || physical - base >= PAGE_SIZE) continue;
        RtlCopyMemory(destination,
            storage.pages[kVmxProbeGuestPageCount + level] + (physical - base), length);
        return true;
    }
    return false;
}

NTSTATUS VerifyResidentProbeTables(ProbeSelftestStorage& storage) {
    VmxProbePageInventory inventory = {};
    inventory.identity = kSelfCheckIdentity;
    inventory.count = kResidentPageCount;
    VmxProbeEptTableFrames frames = {};
    // a virtually contiguous pool has to be inspected one page at a time
    for (u32 index = 0; index < inventory.count; ++index) {
        const auto physical = static_cast<u64>(MmGetPhysicalAddress(storage.pages[index]).QuadPart);
        if (index < kVmxProbeGuestPageCount) {
            inventory.pages[index] = {
                static_cast<u64>(index + 1U) * PAGE_SIZE, physical, kPayloadRoles[index]};
        } else {
            inventory.pages[index] = {0, physical, VmxProbePageRole::Control};
            frames.physical[index - kVmxProbeGuestPageCount] = physical;
        }
    }
    const EptpConfig eptp{sizeof(EptpConfig), kEptContractVersion, frames.physical[0],
        kEptMemoryTypeWb, kEptMinWalkLength, 0, 0, kSelfCheckIdentity.generation};
    if (!BuildVmxProbeEptImage(inventory, kSelfCheckIdentity, eptp,
            kEptMaxPhysicalAddressBits, frames, storage.image)) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    for (u32 level = 0; level < kVmxProbeEptTableCount; ++level) {
        RtlCopyMemory(storage.pages[kVmxProbeGuestPageCount + level],
                      storage.image.entries[level], PAGE_SIZE);
    }
    const Ept12Memory readback{&storage, ReadResidentProbeEntry};
    return VerifyVmxProbeEptTableCopy(storage.image, readback)
               ? STATUS_SUCCESS : STATUS_DATA_ERROR;
}

NTSTATUS RunResidentProbeEptSelftest() {
    void* pool = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(ProbeSelftestStorage),
                                 kProbeReadbackTag);
    if (pool == nullptr) return STATUS_INSUFFICIENT_RESOURCES;
    auto* storage = new (pool) ProbeSelftestStorage;
    const NTSTATUS status = VerifyResidentProbeTables(*storage);
    ExFreePoolWithTag(pool, kProbeReadbackTag);
    return status;
}

}  // namespace

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver_object,
                                 PUNICODE_STRING registry_path) {
    const NTSTATUS selftest = RunResidentProbeEptSelftest();
    KNHV_PASSIVE_PRINT("[KNHV] probe EPT resident readback: status=0x%08lX tables=%u leaves=%u\n",
                       static_cast<ULONG>(selftest),
                       NT_SUCCESS(selftest) ? knhv::kVmxProbeEptTableCount : 0U,
                       NT_SUCCESS(selftest) ? knhv::kVmxProbeGuestPageCount : 0U);
    return knhv::KnHvInitializeControlDriver(driver_object, registry_path,
                                             TRUE);
}
