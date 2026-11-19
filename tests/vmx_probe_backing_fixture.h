#pragma once

#include "knhv_ept12_walk.h"
#include "knhv_vmx_probe_payload.h"

namespace knhv_tests {

constexpr knhv::u64 kProbeBackingRoot = 0x18000;
constexpr knhv::u64 kProbeVmcsFrame = 0x50000;
constexpr knhv::u32 kProbeBackingTimerRateShift = 3;
constexpr knhv::u64 kProbeBackingEptPointer =
    kProbeBackingRoot | ((knhv::kVmxProbeEptTableCount - 1U) << 3U) | knhv::kEptMemoryTypeWb;

struct ProbeBackingFixture {
    ProbeBackingFixture(const knhv::VmxProbeEptIdentity& identity,
                         const knhv::VmxProbePayloadPage& code_page,
                         const knhv::VmxProbePayloadPage& result_page);
    ProbeBackingFixture(const ProbeBackingFixture&) = delete;
    ProbeBackingFixture& operator=(const ProbeBackingFixture&) = delete;

    knhv::VmxProbeResidentBacking View() const;

    knhv::VmxProbeEptImage ept_copy{};
    knhv::VmxProbeGuestPageTables guest_copy{};
    knhv::VmxProbeCapabilityObservation vmcs_observation{};
    knhv::VmxProbeVmcsPage vmcs_page{};
    knhv::u64 read_calls = 0;
    knhv::u64 lookup_calls = 0;
    const knhv::VmxProbePayloadPage* code;
    const knhv::VmxProbePayloadPage* result;

private:
    static bool Read(void* context, knhv::u64 physical, void* destination, knhv::u32 length);
    static const knhv::VmxProbePayloadPage* Lookup(void* context, knhv::u64 frame);

    knhv::VmxProbePageInventory inventory_{};
    knhv::VmxProbeEptImage image_{};
    knhv::VmxProbeGuestPageTables guest_tables_{};
    knhv::GuestAddressSpace space_{};
    knhv::Ept12Memory readback_{this, Read};
    const knhv::VmxProbeVmcsBacking vmcs_{kProbeVmcsFrame, vmcs_observation, vmcs_page};
};

}  // namespace knhv_tests
