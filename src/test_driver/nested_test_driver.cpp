#include <ntddk.h>

#include "knhv_control_device.h"
#include "knhv_ept12_walk.h"
#include "knhv_logging.h"
#include "knhv_vmx_probe_ept.h"
#include "knhv_vmx_probe_guest.h"
#include "knhv_vmx_probe_payload.h"
#include "knhv_vmx_probe_preflight.h"

namespace {

using namespace knhv;

constexpr ULONG kProbeReadbackTag = 0x5250454BU;
constexpr u32 kResidentPageCount = kVmxProbeGuestPageCount + kVmxProbeEptTableCount;
constexpr HvSessionKey kSelfCheckSession{1, 1, 0};
constexpr u64 kSelfCheckGeneration = 1;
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
    VmxProbeAddressSample address;
};

struct ResidentPagingReadback {
    ProbeSelftestStorage& storage;
    const VmxProbePageInventory& inventory;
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
    const auto& view = *static_cast<const ResidentPagingReadback*>(context);
    for (u32 index = kVmxProbePayloadPageCount; index < kResidentPageCount; ++index) {
        const auto base = view.inventory.pages[index].backing_physical;
        if (physical < base || physical - base >= PAGE_SIZE) continue;
        const auto* page = static_cast<const UCHAR*>(ResidentPage(view.storage, index));
        RtlCopyMemory(destination, page + (physical - base), length);
        return true;
    }
    return false;
}

NTSTATUS VerifyResidentProbeTables(ProbeSelftestStorage& storage,
                                  const GuestAddressSpace& space,
                                  const VmxProbeAddressSample& address,
                                  const VmxProbeEptIdentity& identity, NTSTATUS& combined) {
    if (!IsVmxProbePhysicalWidthValid(address.physical_bits)) {
        combined = STATUS_NOT_SUPPORTED;
        return STATUS_NOT_SUPPORTED;
    }
    VmxProbePageInventory inventory = {};
    inventory.identity = identity;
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
        kEptMemoryTypeWb, kEptMinWalkLength, 0, 0, identity.generation};
    if (!BuildVmxProbeEptImage(inventory, identity, eptp,
            address.physical_bits, frames, storage.image)) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    for (u32 level = 0; level < kVmxProbeEptTableCount; ++level) {
        RtlCopyMemory(storage.ept_tables[level], storage.image.entries[level], PAGE_SIZE);
    }
    ResidentPagingReadback view{storage, inventory};
    const Ept12Memory readback{&view, ReadResidentProbeEntry};
    if (!VerifyVmxProbeEptTableCopy(inventory, storage.image, frames,
                                   address.physical_bits, readback)) {
        return STATUS_DATA_ERROR;
    }
    if (address.nx != VmxProbeNxState::Supported) {
        combined = STATUS_NOT_SUPPORTED;
        return STATUS_SUCCESS;
    }
    auto bound_space = space;
    bound_space.max_physical_address_bits = address.physical_bits;
    combined = VerifyVmxProbeCombinedTranslations(bound_space, storage.guest_tables,
        inventory, eptp, address.physical_bits, readback)
                   ? STATUS_SUCCESS : STATUS_DATA_ERROR;
    return STATUS_SUCCESS;
}

NTSTATUS PrepareResidentProbePayload(ProbeSelftestStorage& storage,
                                     const VmxProbeEptIdentity& identity, VmxProbeRoundTrip& trial) {
    auto& code = storage.payload[kCodePageIndex];
    auto& result = storage.payload[kResultPageIndex];
    // the software self-test only checks payload preparation and never requests an entry permit
    const VmxProbeRoundRequest request{identity, 1, 1, 0, 1, 1};
    return PrepareVmxProbePayload(request.ticket, code, result) &&
           trial.Begin(request, code, result)
               ? STATUS_SUCCESS : STATUS_DATA_ERROR;
}

ResidentProbeSelftestResult RunResidentProbeSelftest() {
    const auto address = CaptureVmxProbeAddressSample(kSelfCheckGeneration);
    const VmxProbeEptIdentity identity{kSelfCheckSession, address.generation, address.logical_index};
    void* pool = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(ProbeSelftestStorage),
                                 kProbeReadbackTag);
    if (pool == nullptr) {
        return {STATUS_INSUFFICIENT_RESOURCES, STATUS_INSUFFICIENT_RESOURCES,
                STATUS_INSUFFICIENT_RESOURCES, STATUS_INSUFFICIENT_RESOURCES, address};
    }
    auto* storage = new (pool) ProbeSelftestStorage;
    VmxProbeRoundTrip trial;
    NTSTATUS payload = PrepareResidentProbePayload(*storage, identity, trial);
    const auto space = PrepareVmxProbeGuestTables(storage->guest_tables);
    const NTSTATUS guest = VerifyVmxProbeGuestTranslations(space, storage->guest_tables)
                               ? STATUS_SUCCESS : STATUS_DATA_ERROR;
    NTSTATUS combined = STATUS_INVALID_DEVICE_STATE;
    const NTSTATUS ept = VerifyResidentProbeTables(*storage, space, address, identity, combined);
    trial.Abort();
    if (trial.TryReleasePages()) {
        ExFreePoolWithTag(pool, kProbeReadbackTag);
    } else {
        payload = STATUS_DEVICE_BUSY;
    }
    return {ept, guest, combined, payload, address};
}

}  // namespace

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver_object,
                                 PUNICODE_STRING registry_path) {
    const auto selftest = RunResidentProbeSelftest();
    KNHV_PASSIVE_PRINT("[KNHV] probe address observation: cpu=%u width=%u nx=%u\n",
                       selftest.address.logical_index, selftest.address.physical_bits,
                       static_cast<u32>(selftest.address.nx));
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
