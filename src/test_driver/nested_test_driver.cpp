#include <ntddk.h>

#include "knhv_control_device.h"
#include "knhv_ept12_walk.h"
#include "knhv_logging.h"
#include "knhv_vmx_probe_ept.h"
#include "knhv_vmx_probe_guest.h"
#include "knhv_vmx_probe_payload.h"

namespace {

using namespace knhv;

constexpr ULONG kProbeReadbackTag = 0x5250454BU;
constexpr u32 kResidentPageCount = kVmxProbeGuestPageCount + kVmxProbeEptTableCount;
constexpr VmxProbeEptIdentity kSelfCheckIdentity{{1, 1, 0}, 1, 0};
constexpr VmxProbeRoundRequest kSelfCheckPayloadRequest{kSelfCheckIdentity, 1, 1};
constexpr auto kCodePageIndex = kVmxProbeCodeGpa / kEptPageSize - 1U;
constexpr auto kResultPageIndex = kVmxProbeResultGpa / kEptPageSize - 1U;

struct ProbeSelftestStorage {
    static void* operator new(SIZE_T, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}

    VmxProbePayloadPage payload[kVmxProbePayloadPageCount];
    VmxProbeGuestPageTables guest_tables;
    UCHAR ept_tables[kVmxProbeEptTableCount][PAGE_SIZE];
    VmxProbeEptImage image;
};
static_assert(PAGE_SIZE == kEptPageSize);
static_assert(offsetof(ProbeSelftestStorage, guest_tables) == kVmxProbePayloadPageCount * PAGE_SIZE);
static_assert(offsetof(ProbeSelftestStorage, ept_tables) == kVmxProbeGuestPageCount * PAGE_SIZE);
static_assert(offsetof(ProbeSelftestStorage, image) == kResidentPageCount * PAGE_SIZE);

struct ResidentProbeSelftestResult {
    NTSTATUS ept;
    NTSTATUS guest;
    NTSTATUS combined;
    NTSTATUS payload;
};

struct ResidentEptReadback {
    const ProbeSelftestStorage& storage;
    const VmxProbeEptTableFrames& frames;
};

void* ResidentPage(ProbeSelftestStorage& storage, u32 index) {
    if (index < kVmxProbePayloadPageCount) return storage.payload[index];
    if (index < kVmxProbeGuestPageCount) {
        return storage.guest_tables.entries[index - kVmxProbePayloadPageCount];
    }
    return storage.ept_tables[index - kVmxProbeGuestPageCount];
}

bool ReadResidentProbeEntry(void* context, u64 physical, void* destination, u32 length) {
    if (context == nullptr || destination == nullptr || length != sizeof(u64) ||
        (physical % sizeof(u64)) != 0) return false;
    const auto& view = *static_cast<const ResidentEptReadback*>(context);
    for (u32 level = 0; level < kVmxProbeEptTableCount; ++level) {
        const auto base = view.frames.physical[level];
        if (physical < base || physical - base >= PAGE_SIZE) continue;
        RtlCopyMemory(destination,
                      view.storage.ept_tables[level] + (physical - base), length);
        return true;
    }
    return false;
}

NTSTATUS VerifyResidentProbeTables(ProbeSelftestStorage& storage,
                                  const GuestAddressSpace& space, NTSTATUS& combined) {
    VmxProbePageInventory inventory = {};
    inventory.identity = kSelfCheckIdentity;
    inventory.count = kResidentPageCount;
    VmxProbeEptTableFrames frames = {};
    // a virtually contiguous pool has to be inspected one page at a time
    for (u32 index = 0; index < inventory.count; ++index) {
        const auto physical = static_cast<u64>(
            MmGetPhysicalAddress(ResidentPage(storage, index)).QuadPart);
        if (index < kVmxProbeGuestPageCount) {
            inventory.pages[index] = {
                VmxProbeGuestPageGpa(index), physical, kVmxProbeGuestPageRoles[index]};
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
        RtlCopyMemory(storage.ept_tables[level], storage.image.entries[level], PAGE_SIZE);
    }
    ResidentEptReadback view{storage, frames};
    const Ept12Memory readback{&view, ReadResidentProbeEntry};
    if (!VerifyVmxProbeEptTableCopy(storage.image, readback)) return STATUS_DATA_ERROR;
    combined = VerifyVmxProbeCombinedTranslations(space, storage.guest_tables,
        inventory, eptp, kEptMaxPhysicalAddressBits, readback)
                   ? STATUS_SUCCESS : STATUS_DATA_ERROR;
    return STATUS_SUCCESS;
}

NTSTATUS PrepareResidentProbePayload(ProbeSelftestStorage& storage) {
    auto& code = storage.payload[kCodePageIndex];
    auto& result = storage.payload[kResultPageIndex];
    VmxProbeRoundTrip trial;
    return PrepareVmxProbePayload(kSelfCheckPayloadRequest.ticket, code, result) &&
           trial.Begin(kSelfCheckPayloadRequest, code, result)
               ? STATUS_SUCCESS : STATUS_DATA_ERROR;
}

ResidentProbeSelftestResult RunResidentProbeSelftest() {
    void* pool = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(ProbeSelftestStorage),
                                 kProbeReadbackTag);
    if (pool == nullptr) {
        return {STATUS_INSUFFICIENT_RESOURCES, STATUS_INSUFFICIENT_RESOURCES,
                STATUS_INSUFFICIENT_RESOURCES, STATUS_INSUFFICIENT_RESOURCES};
    }
    auto* storage = new (pool) ProbeSelftestStorage;
    const NTSTATUS payload = PrepareResidentProbePayload(*storage);
    const auto space = PrepareVmxProbeGuestTables(storage->guest_tables);
    const NTSTATUS guest = VerifyVmxProbeGuestTranslations(space, storage->guest_tables)
                               ? STATUS_SUCCESS : STATUS_DATA_ERROR;
    NTSTATUS combined = STATUS_INVALID_DEVICE_STATE;
    const NTSTATUS ept = VerifyResidentProbeTables(*storage, space, combined);
    ExFreePoolWithTag(pool, kProbeReadbackTag);
    return {ept, guest, combined, payload};
}

}  // namespace

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver_object,
                                 PUNICODE_STRING registry_path) {
    const auto selftest = RunResidentProbeSelftest();
    KNHV_PASSIVE_PRINT("[KNHV] probe EPT resident readback: status=0x%08lX tables=%u leaves=%u\n",
                       static_cast<ULONG>(selftest.ept),
                       NT_SUCCESS(selftest.ept) ? knhv::kVmxProbeEptTableCount : 0U,
                       NT_SUCCESS(selftest.ept) ? knhv::kVmxProbeGuestPageCount : 0U);
    KNHV_PASSIVE_PRINT("[KNHV] probe guest paging: status=0x%08lX tables=%u leaves=%u\n",
                       static_cast<ULONG>(selftest.guest),
                       NT_SUCCESS(selftest.guest) ? knhv::kVmxProbeGuestTablePages : 0U,
                       NT_SUCCESS(selftest.guest) ? knhv::kVmxProbePayloadPageCount : 0U);
    KNHV_PASSIVE_PRINT("[KNHV] probe combined walk: status=0x%08lX tables=%u leaves=%u\n",
                       static_cast<ULONG>(selftest.combined),
                       NT_SUCCESS(selftest.combined) ? knhv::kVmxProbeGuestTablePages : 0U,
                       NT_SUCCESS(selftest.combined) ? knhv::kVmxProbePayloadPageCount : 0U);
    KNHV_PASSIVE_PRINT("[KNHV] probe payload prepared: status=0x%08lX bytes=%u slots=%u\n",
                       static_cast<ULONG>(selftest.payload),
                       NT_SUCCESS(selftest.payload) ? knhv::kVmxProbePayloadCodeBytes : 0U,
                       NT_SUCCESS(selftest.payload) ? knhv::kVmxProbePayloadMarkerCount : 0U);
    return knhv::KnHvInitializeControlDriver(driver_object, registry_path,
                                             TRUE);
}
