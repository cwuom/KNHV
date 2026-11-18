#pragma once

#include "knhv_ept12_walk.h"
#include "knhv_vmx_probe_payload.h"

namespace knhv_tests {

constexpr knhv::u64 kProbeBackingRoot = 0x18000;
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
    knhv::u64 read_calls = 0;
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
};

}  // namespace knhv_tests
