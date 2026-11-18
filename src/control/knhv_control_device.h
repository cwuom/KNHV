#pragma once

#include <ntddk.h>

#include "knhv_control_ioctl.h"
#include "resident_probe_session.h"
#include "synthetic_guest_backing.h"

namespace knhv {

constexpr u32 kMaxClientSessions = kSyntheticGuestSlots;

struct KnHvSoftwareResidentProbe;

struct KnHvResidentProbeLifecycle {
    KnHvSoftwareResidentProbe* (*prepare)(const HvSessionKey& key);
    // software-only nonpaged allocations must be returned synchronously at DISPATCH_LEVEL
    void (*release)(KnHvSoftwareResidentProbe* backing);
};

struct KnHvClientSession {
    KnHvClientSessionState state;
    u8 nested_ready;
    u16 reserved;
    PFILE_OBJECT owner_file;
    KnHvSoftwareResidentProbe* resident_probe;
    HvSessionStatusOut status;
    HvOwnerLeaseV2 lease;
    u8 lease_active;
    u8 lease_reserved[7];
    NestedVcpu nested_vcpu;
    u64 last_exit_sequence;
    InterruptState exit_interrupt_scratch;
    SyntheticGuestBacking guest_memory;
};

struct KnHvDeviceExtension {
    PDEVICE_OBJECT device;
    UNICODE_STRING dos_name;
    KSPIN_LOCK state_lock;
    IO_REMOVE_LOCK remove_lock;
    u8 nested_test_driver;
    u8 initialized;
    u16 reserved;
    u64 last_device_identity;
    u32 active_sessions;
    u32 reserved2;
    HvCapabilitySnapshot capabilities;
    NestedRuntimeProfile nested_runtime;
    SyntheticGuestPages* synthetic_guest_pages;
    KnHvResidentProbeLifecycle resident_lifecycle;
    ResidentProbeReleaseLog resident_releases;
    KnHvClientSession sessions[kMaxClientSessions];
};

extern "C" NTSTATUS KnHvInitializeControlDriver(
    PDRIVER_OBJECT driver_object, PUNICODE_STRING registry_path,
    BOOLEAN nested_test_driver);
NTSTATUS KnHvInitializeControlDriverWithProbe(
    PDRIVER_OBJECT driver_object, PUNICODE_STRING registry_path,
    const KnHvResidentProbeLifecycle& resident_lifecycle);
extern "C" void KnHvUnloadControlDriver(PDRIVER_OBJECT driver_object);
extern "C" NTSTATUS KnHvDispatchCreate(PDEVICE_OBJECT device_object,
                                        PIRP irp);
extern "C" NTSTATUS KnHvDispatchCleanupOrClose(PDEVICE_OBJECT device_object,
                                               PIRP irp);
extern "C" NTSTATUS KnHvDispatchUnsupported(PDEVICE_OBJECT device_object,
                                              PIRP irp);
extern "C" NTSTATUS KnHvDispatchDeviceControl(PDEVICE_OBJECT device_object,
                                               PIRP irp);

}  // namespace knhv
