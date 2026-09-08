#pragma once

#include "knhv_ept.h"
#include "knhv_nested.h"
#include "knhv_vpid.h"

namespace knhv {

constexpr u32 kVmcs02ModelVersion = 1U;
constexpr u32 kVmcs02MaxStructSize = 4096U;
constexpr u32 kVmcs02PrimaryActivateSecondary = 1U << 31;
constexpr u32 kVmcs02EptBindingContractVersion = 1U;
constexpr u32 kVmcs02EptBindingRequireMemoryTypeMatch = 1U << 0;
constexpr u32 kVmcs02EptBindingKnownFlagMask =
    kVmcs02EptBindingRequireMemoryTypeMatch;
constexpr u32 kVmcs02VpidBindingContractVersion = 1U;

enum class Vmcs02BuildStatus : u32 {
    Success = 0,
    InvalidParameter = 1,
    Vmcs12Invalid = 2,
    ControlConflict = 3,
    CapabilityMismatch = 4,
    AddressInvalid = 5,
    GenerationMismatch = 6,
    EptCompositionRequired = 7,
};

#pragma pack(push, 8)

struct Vmcs12Model {
    u32 size;
    u32 version;
    u32 revision;
    u32 state;
    u32 pin_controls;
    u32 primary_controls;
    u32 secondary_controls;
    u32 exit_controls;
    u32 entry_controls;
    u32 exception_bitmap;
    u32 reserved;
    u64 guest_cr0;
    u64 guest_cr3;
    u64 guest_cr4;
    u64 guest_rip;
    u64 guest_rsp;
    u64 guest_rflags;
    u64 ept_pointer;
    u64 vpid;
};

struct Vmcs02Policy {
    u32 size;
    u32 version;
    u32 required_pin_controls;
    u32 required_primary_controls;
    u32 required_secondary_controls;
    u32 required_exit_controls;
    u32 required_entry_controls;
    u32 forbidden_pin_controls;
    u32 forbidden_primary_controls;
    u32 forbidden_secondary_controls;
    u32 forbidden_exit_controls;
    u32 forbidden_entry_controls;
    u32 reserved;
    u64 host_cr0;
    u64 host_cr3;
    u64 host_cr4;
    u64 host_rsp;
    u64 host_rip;
    u64 ept_pointer;
    u64 io_bitmap_a;
    u64 io_bitmap_b;
    u64 msr_bitmap;
    u64 generation;
};

struct Vmcs02Image {
    u32 size;
    u32 version;
    u32 status;
    u32 reserved;
    u32 pin_controls;
    u32 primary_controls;
    u32 secondary_controls;
    u32 exit_controls;
    u32 entry_controls;
    u32 exception_bitmap;
    u32 reserved2;
    u64 guest_cr0;
    u64 guest_cr3;
    u64 guest_cr4;
    u64 guest_rip;
    u64 guest_rsp;
    u64 guest_rflags;
    u64 host_cr0;
    u64 host_cr3;
    u64 host_cr4;
    u64 host_rsp;
    u64 host_rip;
    u64 ept_pointer;
    u64 io_bitmap_a;
    u64 io_bitmap_b;
    u64 msr_bitmap;
    u64 generation;
};

struct Vmcs02EptBinding {
    u32 size;
    u32 version;
    u64 generation;
    u64 l1_ept_pointer;
    u64 composed_ept_pointer;
    u32 flags;
    u32 reserved;
};

struct Vmcs02VpidBinding {
    u32 size;
    u32 version;
    u32 l1_vpid;
    u32 l0_vpid;
    u64 owner_id;
    u64 generation;
    u64 allocation_sequence;
    u32 reserved;
    u32 reserved2;
};

#pragma pack(pop)

bool ReadVmcs12Model(const NestedVcpu* vcpu, const NestedVmcs12* vmcs,
                     Vmcs12Model* model);
bool IsVmcs12ModelValid(const Vmcs12Model* model,
                        const NestedCapabilities* capabilities);
Vmcs02BuildStatus BuildVmcs02Model(const Vmcs12Model* vmcs12,
                                    const NestedCapabilities* capabilities,
                                    const Vmcs02Policy* policy,
                                    Vmcs02Image* image);
bool IsVmcs02EptBindingValid(const Vmcs02EptBinding* binding,
                             const NestedCapabilities* capabilities);
bool IsVmcs02EptBindingCompatible(const Vmcs12Model* vmcs12,
                                  const Vmcs02Policy* policy,
                                  const Vmcs02EptBinding* binding,
                                  const NestedCapabilities* capabilities);
Vmcs02BuildStatus BuildVmcs02ModelWithEpt(
    const Vmcs12Model* vmcs12, const NestedCapabilities* capabilities,
    const Vmcs02Policy* policy, const Vmcs02EptBinding* binding,
    Vmcs02Image* image);
EptCompositionResult ResolveVmcs02Ept(
    const Vmcs02EptBinding* binding, const NestedCapabilities* capabilities,
    const EptMapping* ept12_mappings, u32 ept12_count,
    const EptMapping* ept01_mappings, u32 ept01_count,
    const EptCompositionQuery* query);
bool IsVmcs02VpidBindingValid(const Vmcs02VpidBinding* binding,
                              const NestedCapabilities* capabilities);
bool BindVmcs02Vpid(const Vmcs12Model* vmcs12, const VpidLease* lease,
                    const NestedCapabilities* capabilities,
                    Vmcs02VpidBinding* binding);
bool IsVmcs02VpidBindingCompatible(const Vmcs12Model* vmcs12,
                                   const VpidLease* lease,
                                   const Vmcs02VpidBinding* binding,
                                   const NestedCapabilities* capabilities);
bool ResolveVmcs02Vpid(const Vmcs02VpidBinding* binding,
                       const NestedCapabilities* capabilities, u32 l1_vpid,
                       u64 generation, u32* l0_vpid);
bool IsVmcs02ImageValid(const Vmcs02Image* image,
                        const NestedCapabilities* capabilities,
                        const Vmcs02Policy* policy);

}  // namespace knhv

#ifdef __cplusplus
static_assert(sizeof(knhv::Vmcs12Model) == 112,
              "VMCS12 model ABI changed");
static_assert(sizeof(knhv::Vmcs02Policy) == 136,
              "VMCS02 policy ABI changed");
static_assert(sizeof(knhv::Vmcs02Image) == 176,
              "VMCS02 image ABI changed");
static_assert(sizeof(knhv::Vmcs02EptBinding) == 40,
              "VMCS02 EPT binding ABI changed");
static_assert(sizeof(knhv::Vmcs02VpidBinding) == 48,
              "VMCS02 VPID binding ABI changed");
#endif
