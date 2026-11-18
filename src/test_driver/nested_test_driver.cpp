#include <ntddk.h>

#include "knhv_control_device.h"
#include "knhv_ept12_walk.h"
#include "knhv_logging.h"
#include "knhv_vmx_probe_ept.h"
#include "knhv_vmx_probe_guest.h"
#include "knhv_vmx_probe_payload.h"
#include "knhv_vmx_probe_preflight.h"

namespace knhv {

struct KnHvSoftwareResidentProbe {
    static void* operator new(SIZE_T, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}

    VmxProbePayloadPage payload[kVmxProbePayloadPageCount];
    VmxProbeGuestPageTables guest_tables;
    UCHAR ept_tables[kVmxProbeEptTableCount][PAGE_SIZE];
    VmxProbeVmcsPage vmcs;
    VmxProbeEptImage image;
    // registration is independent of the table image and shares the page owner's lifetime
    VmxProbePageInventory inventory;
    VmxProbeEptTableFrames frames;
    u64 vmcs_frame;
    GuestAddressSpace space;
    bool nx_supported;
};

}  // namespace knhv

namespace {

using namespace knhv;

constexpr ULONG kProbeReadbackTag = 0x5250454BU;
constexpr u32 kResidentPageCount = kVmxProbeGuestPageCount + kVmxProbeEptTableCount;
constexpr HvSessionKey kSelfCheckSession{1, 1, 0};
constexpr u64 kSelfCheckGeneration = 1;
constexpr u32 kSelfCheckTicket = 1;
constexpr auto kCodePageIndex = kVmxProbeCodeGpa / kEptPageSize - 1U;
constexpr auto kResultPageIndex = kVmxProbeResultGpa / kEptPageSize - 1U;

static_assert(PAGE_SIZE == kEptPageSize);
static_assert(offsetof(KnHvSoftwareResidentProbe, guest_tables) == kVmxProbePayloadPageCount * PAGE_SIZE);
static_assert(offsetof(KnHvSoftwareResidentProbe, ept_tables) == kVmxProbeGuestPageCount * PAGE_SIZE);
static_assert(offsetof(KnHvSoftwareResidentProbe, vmcs) == kResidentPageCount * PAGE_SIZE);
static_assert(offsetof(KnHvSoftwareResidentProbe, image) == (kResidentPageCount + 1U) * PAGE_SIZE);

struct ResidentProbeSelftestResult {
    NTSTATUS ept;
    NTSTATUS guest;
    NTSTATUS combined;
    NTSTATUS payload;
    NTSTATUS vmcs;
    u32 vmcs_revision;
    VmxProbeAddressSample address;
};

void* ResidentPage(KnHvSoftwareResidentProbe& storage, u32 index) {
    if (index < kVmxProbePayloadPageCount) return storage.payload[index];
    if (index < kVmxProbeGuestPageCount) {
        return storage.guest_tables.entries[index - kVmxProbePayloadPageCount];
    }
    return storage.ept_tables[index - kVmxProbeGuestPageCount];
}

bool ReadResidentProbeEntry(void* context, u64 physical, void* destination, u32 length) {
    if (context == nullptr || destination == nullptr || length != sizeof(u64) ||
        (physical % sizeof(u64)) != 0) return false;
    auto& storage = *static_cast<KnHvSoftwareResidentProbe*>(context);
    for (u32 index = kVmxProbePayloadPageCount; index < kResidentPageCount; ++index) {
        const auto base = storage.inventory.pages[index].backing_physical;
        if (physical < base || physical - base >= PAGE_SIZE) continue;
        const auto* page = static_cast<const UCHAR*>(ResidentPage(storage, index));
        RtlCopyMemory(destination, page + (physical - base), length);
        return true;
    }
    return false;
}

const VmxProbePayloadPage* FindResidentProbePayload(void* context, u64 frame) {
    if (context == nullptr) return nullptr;
    const auto& storage = *static_cast<const KnHvSoftwareResidentProbe*>(context);
    if (frame == storage.inventory.pages[kCodePageIndex].backing_physical) {
        return &storage.payload[kCodePageIndex];
    }
    if (frame == storage.inventory.pages[kResultPageIndex].backing_physical) {
        return &storage.payload[kResultPageIndex];
    }
    return nullptr;
}

NTSTATUS RecordResidentBackingStatus(VmxProbeBackingStatus status,
                                     ResidentProbeSelftestResult& result) {
    switch (status) {
    case VmxProbeBackingStatus::Ready:
        result.combined = STATUS_SUCCESS;
        return STATUS_SUCCESS;
    case VmxProbeBackingStatus::PayloadRejected:
        result.combined = STATUS_SUCCESS;
        result.payload = STATUS_DATA_ERROR;
        return STATUS_SUCCESS;
    case VmxProbeBackingStatus::GuestRejected:
        result.combined = STATUS_DATA_ERROR;
        return STATUS_SUCCESS;
    case VmxProbeBackingStatus::NxUnavailable:
        result.combined = STATUS_NOT_SUPPORTED;
        return STATUS_SUCCESS;
    default:
        return STATUS_DATA_ERROR;
    }
}

NTSTATUS VerifyResidentProbeTables(KnHvSoftwareResidentProbe& storage,
                                  const GuestAddressSpace& space,
                                  const VmxProbeEptIdentity& identity,
                                  ResidentProbeSelftestResult& result) {
    const auto& address = result.address;
    if (!IsVmxProbePhysicalWidthValid(address.physical_bits)) {
        result.combined = STATUS_NOT_SUPPORTED;
        return STATUS_NOT_SUPPORTED;
    }
    auto& inventory = storage.inventory;
    inventory.identity = identity;
    inventory.count = kResidentPageCount;
    auto& frames = storage.frames;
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
    const Ept12Memory readback{&storage, ReadResidentProbeEntry};
    storage.space = space;
    storage.space.max_physical_address_bits = address.physical_bits;
    storage.nx_supported = address.nx == VmxProbeNxState::Supported;
    const VmxProbeResidentBacking backing{inventory, storage.image, frames, storage.space,
        storage.guest_tables, readback, FindResidentProbePayload,
        storage.nx_supported};
    const auto status = VerifyVmxProbePreparedBacking(backing, identity, storage.image.ept_pointer,
        kSelfCheckTicket, storage.payload[kCodePageIndex], storage.payload[kResultPageIndex]);
    return RecordResidentBackingStatus(status, result);
}

NTSTATUS PrepareResidentVmcsPage(KnHvSoftwareResidentProbe& storage,
                                 const VmxProbeCapabilityObservation& observation) {
    if (!IsVmxCapabilitySampleUsable(&observation.sample)) return STATUS_NOT_SUPPORTED;
    // keep the VMCS address outside the inventory walked by the guest and EPT readers
    storage.vmcs_frame = static_cast<u64>(MmGetPhysicalAddress(&storage.vmcs).QuadPart);
    const VmxProbeVmcsBacking vmcs{storage.vmcs_frame, observation, storage.vmcs};
    return PrepareVmxProbeVmcsPage(observation, storage.inventory, storage.vmcs_frame, storage.vmcs) &&
           VerifyUnexposedVmxProbeVmcs(vmcs, storage.inventory) ? STATUS_SUCCESS : STATUS_DATA_ERROR;
}

ResidentProbeSelftestResult PrepareResidentProbe(KnHvSoftwareResidentProbe& storage,
                                                 const VmxProbeEptIdentity& identity,
                                                 const VmxProbeCapabilityObservation& observation) {
    ResidentProbeSelftestResult result{STATUS_INVALID_DEVICE_STATE, STATUS_INVALID_DEVICE_STATE,
        STATUS_INVALID_DEVICE_STATE, STATUS_INVALID_DEVICE_STATE, STATUS_INVALID_DEVICE_STATE, 0,
        observation.address};
    result.payload = PrepareVmxProbePayload(kSelfCheckTicket, storage.payload[kCodePageIndex],
        storage.payload[kResultPageIndex]) ? STATUS_SUCCESS : STATUS_DATA_ERROR;
    const auto space = PrepareVmxProbeGuestTables(storage.guest_tables);
    result.guest = VerifyVmxProbeGuestTranslations(space, storage.guest_tables)
                               ? STATUS_SUCCESS : STATUS_DATA_ERROR;
    result.ept = VerifyResidentProbeTables(storage, space, identity, result);
    if (NT_SUCCESS(result.ept)) result.vmcs = PrepareResidentVmcsPage(storage, observation);
    if (NT_SUCCESS(result.vmcs)) result.vmcs_revision = storage.vmcs.revision;
    return result;
}

KnHvSoftwareResidentProbe* AllocateResidentProbe() {
    void* pool = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(KnHvSoftwareResidentProbe),
                                 kProbeReadbackTag);
    return pool != nullptr ? new (pool) KnHvSoftwareResidentProbe : nullptr;
}

void FreeResidentProbe(KnHvSoftwareResidentProbe& storage) {
    void* pool = &storage;
    storage.~KnHvSoftwareResidentProbe();
    ExFreePoolWithTag(pool, kProbeReadbackTag);
}

ResidentProbeSelftestResult RunResidentProbeSelftest(const VmxProbeCapabilityObservation& observation) {
    const auto& address = observation.address;
    const VmxProbeEptIdentity identity{kSelfCheckSession, address.generation, address.logical_index};
    auto* storage = AllocateResidentProbe();
    if (storage == nullptr) {
        return {STATUS_INSUFFICIENT_RESOURCES, STATUS_INSUFFICIENT_RESOURCES,
                STATUS_INSUFFICIENT_RESOURCES, STATUS_INSUFFICIENT_RESOURCES,
                STATUS_INSUFFICIENT_RESOURCES, 0, address};
    }
    auto result = PrepareResidentProbe(*storage, identity, observation);
    FreeResidentProbe(*storage);
    return result;
}

KnHvSoftwareResidentProbe* PrepareSessionResidentProbe(const HvSessionKey& key) {
    const auto observation = CaptureVmxProbeCapabilityObservation(key.client_id);
    const auto& address = observation.address;
    if (!IsVmxProbePhysicalWidthValid(address.physical_bits) ||
        address.nx != VmxProbeNxState::Supported) return nullptr;
    auto* storage = AllocateResidentProbe();
    if (storage == nullptr) return nullptr;
    const VmxProbeEptIdentity identity{key, address.generation, address.logical_index};
    const auto result = PrepareResidentProbe(*storage, identity, observation);
    KNHV_PASSIVE_PRINT("[KNHV] probe session VMCS page: client=%llu generation=%u "
                       "status=0x%08lX revision=0x%08X\n", key.client_id, key.generation,
                       static_cast<ULONG>(result.vmcs), result.vmcs_revision);
    if (NT_SUCCESS(result.ept) && NT_SUCCESS(result.guest) &&
        NT_SUCCESS(result.combined) && NT_SUCCESS(result.payload)) {
        return storage;
    }
    FreeResidentProbe(*storage);
    return nullptr;
}

void ReleaseSessionResidentProbe(KnHvSoftwareResidentProbe* backing) {
    FreeResidentProbe(*backing);
}

}  // namespace

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver_object,
                                 PUNICODE_STRING registry_path) {
    const auto observation = CaptureVmxProbeCapabilityObservation(kSelfCheckGeneration);
    const auto selftest = RunResidentProbeSelftest(observation);
    const u32 gaps = ClassifyVmxProbeCapabilityGaps(observation.sample, observation.timer,
        observation.address, kSelfCheckGeneration, observation.address.logical_index);
    KNHV_PASSIVE_PRINT("[KNHV] probe address observation: cpu=%u width=%u nx=%u\n",
                       selftest.address.logical_index, selftest.address.physical_bits,
                       static_cast<u32>(selftest.address.nx));
    KNHV_PASSIVE_PRINT("[KNHV] probe control observation: cpu=%u generation=%llu "
                      "sample=0x%02X timer=%u shift=%u gaps=0x%04X\n",
                       observation.address.logical_index, observation.address.generation,
                       observation.sample.status, observation.timer.generation != 0 ? 1U : 0U,
                       observation.timer.rate_shift, gaps);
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
    KNHV_PASSIVE_PRINT("[KNHV] probe VMCS page prepared: status=0x%08lX revision=0x%08X\n",
                       static_cast<ULONG>(selftest.vmcs), selftest.vmcs_revision);
    const KnHvResidentProbeLifecycle resident_lifecycle{
        PrepareSessionResidentProbe, ReleaseSessionResidentProbe};
    return knhv::KnHvInitializeControlDriverWithProbe(driver_object, registry_path,
                                                    resident_lifecycle);
}
