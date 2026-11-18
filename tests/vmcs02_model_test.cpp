#include "test_support.h"

#include "knhv_vmcs02.h"

namespace knhv_tests {
namespace {

knhv::Vmcs12Model MakeVmcs12(const knhv::NestedCapabilities& capabilities) {
    knhv::Vmcs12Model model = {};
    model.size = sizeof(model);
    model.version = knhv::kVmcs02ModelVersion;
    model.revision = capabilities.vmx_revision;
    model.state = static_cast<std::uint32_t>(knhv::Vmcs12State::Active);
    model.primary_controls = knhv::kVmcs02PrimaryActivateSecondary;
    model.secondary_controls = knhv::kNestedSecondaryEnableEpt |
                               knhv::kNestedSecondaryEnableVpid;
    model.guest_cr3 = 0x2000;
    model.guest_rip = 0x100000;
    model.guest_rsp = 0x200000;
    model.guest_rflags = 2;
    model.ept_pointer = 0x5000 | 6ULL | (3ULL << 3);
    model.vpid = 1;
    return model;
}

knhv::Vmcs02Policy MakePolicy() {
    knhv::Vmcs02Policy policy = {};
    policy.size = sizeof(policy);
    policy.version = knhv::kVmcs02ModelVersion;
    policy.required_primary_controls = knhv::kVmcs02PrimaryActivateSecondary;
    policy.required_exit_controls = 1U;
    policy.required_secondary_controls = knhv::kNestedSecondaryEnableEpt;
    policy.host_cr3 = 0x7000;
    policy.host_rip = 0x300000;
    policy.host_rsp = 0x400000;
    policy.ept_pointer = 0x9000 | 6ULL | (3ULL << 3);
    policy.io_bitmap_a = 0xA000;
    policy.io_bitmap_b = 0xB000;
    policy.msr_bitmap = 0xC000;
    policy.generation = 3;
    return policy;
}

knhv::Vmcs02EptBinding MakeEptBinding(
    const knhv::Vmcs12Model& vmcs12, const knhv::Vmcs02Policy& policy) {
    knhv::Vmcs02EptBinding binding = {};
    binding.size = sizeof(binding);
    binding.version = knhv::kVmcs02EptBindingContractVersion;
    binding.generation = policy.generation;
    binding.l1_ept_pointer = vmcs12.ept_pointer;
    binding.composed_ept_pointer = policy.ept_pointer;
    binding.flags = knhv::kVmcs02EptBindingRequireMemoryTypeMatch;
    return binding;
}

knhv::EptMapping MakeMapping(std::uint64_t guest, std::uint64_t host,
                             std::uint64_t generation) {
    knhv::EptMapping mapping = {};
    mapping.size = sizeof(mapping);
    mapping.version = knhv::kEptContractVersion;
    mapping.guest_physical = guest;
    mapping.host_physical = host;
    mapping.page_count = 4;
    mapping.page_order = 0;
    mapping.permissions = knhv::kEptPermissionKnownMask;
    mapping.memory_type = knhv::kEptMemoryTypeWb;
    mapping.flags = knhv::kEptMappingFlagPresent;
    mapping.generation = generation;
    return mapping;
}

knhv::VpidLease MakeL2Lease(const knhv::Vmcs02Policy& policy) {
    knhv::VpidLease lease = {};
    lease.size = sizeof(lease);
    lease.version = knhv::kVpidContractVersion;
    lease.vpid = 7;
    lease.kind = static_cast<std::uint32_t>(knhv::VpidKind::L2);
    lease.state = static_cast<std::uint32_t>(knhv::VpidLeaseState::Active);
    lease.owner_id = 0x55;
    lease.generation = policy.generation;
    lease.allocation_sequence = 7;
    return lease;
}

void CheckVmcs02Build(TestState& state) {
    knhv::NestedCapabilities capabilities = {};
    knhv::InitializeNestedCapabilities(&capabilities);
    knhv::Vmcs12Model vmcs12 = MakeVmcs12(capabilities);
    knhv::Vmcs02Policy policy = MakePolicy();
    knhv::Vmcs02Image image = {};
    const knhv::Vmcs02BuildStatus status =
        knhv::BuildVmcs02Model(&vmcs12, &capabilities, &policy, &image);
    Check(state, "VMCS02 model applies the L0 policy and succeeds",
          status == knhv::Vmcs02BuildStatus::Success &&
              image.status == static_cast<std::uint32_t>(
                  knhv::Vmcs02BuildStatus::Success));
    Check(state, "VMCS02 model preserves guest state and policy generation",
          image.guest_cr3 == vmcs12.guest_cr3 &&
              image.guest_rip == vmcs12.guest_rip &&
              image.host_cr3 == policy.host_cr3 &&
              image.generation == policy.generation);
    Check(state, "VMCS02 model validates the resulting image",
          knhv::IsVmcs02ImageValid(&image, &capabilities, &policy));
    Check(state, "VMCS02 model carries EPT and merged control bits",
          image.ept_pointer == policy.ept_pointer &&
              (image.primary_controls & knhv::kVmcs02PrimaryActivateSecondary) !=
                  0 &&
              (image.exit_controls & policy.required_exit_controls) != 0);

    const knhv::Vmcs02EptBinding binding = MakeEptBinding(vmcs12, policy);
    Check(state, "VMCS02 EPT binding separates L1 and composed roots",
          knhv::IsVmcs02EptBindingValid(&binding, &capabilities) &&
              knhv::IsVmcs02EptBindingCompatible(&vmcs12, &policy, &binding,
                                                 &capabilities));
    knhv::Vmcs02Image bound_image = {};
    Check(state, "VMCS02 builder accepts a matching EPT binding",
          knhv::BuildVmcs02ModelWithEpt(&vmcs12, &capabilities, &policy,
                                        &binding, &bound_image) ==
              knhv::Vmcs02BuildStatus::Success &&
              bound_image.ept_pointer == binding.composed_ept_pointer);

    knhv::EptMapping ept12[] = {MakeMapping(0x0000, 0x2000, policy.generation)};
    knhv::EptMapping ept01[] = {MakeMapping(0x2000, 0x8000, policy.generation)};
    knhv::EptCompositionQuery query = {};
    query.size = sizeof(query);
    query.version = knhv::kEptCompositionContractVersion;
    query.generation = policy.generation;
    query.l2_guest_physical = 0x1234;
    query.access = static_cast<std::uint32_t>(knhv::EptAccess::Read);
    const knhv::EptCompositionResult resolution = knhv::ResolveVmcs02Ept(
        &binding, &capabilities, ept12, 1, ept01, 1, &query);
    Check(state, "VMCS02 EPT binding resolves EPT12 through EPT01",
          resolution.status == static_cast<std::uint32_t>(
                                  knhv::EptCompositionStatus::Hit) &&
              resolution.host_physical == 0x9234 &&
              resolution.generation == policy.generation);
    knhv::EptMapping aliased_ept01[] = {
        ept01[0], MakeMapping(0xA000, 0x9000, policy.generation)};
    aliased_ept01[1].flags |= knhv::kEptMappingFlagHostOwned;
    const auto protected_alias = knhv::ResolveVmcs02Ept(
        &binding, &capabilities, ept12, 1, aliased_ept01, 2, &query);
    Check(state, "VMCS02 EPT binding preserves ownership through backing aliases",
          protected_alias.status == static_cast<std::uint32_t>(
                                        knhv::EptCompositionStatus::HostOwned) &&
              protected_alias.host_physical == 0 &&
              protected_alias.permissions == 0);
    query.generation++;
    Check(state, "VMCS02 EPT binding rejects a stale composition query",
          knhv::ResolveVmcs02Ept(&binding, &capabilities, ept12, 1, ept01, 1,
                                 &query)
                  .status == static_cast<std::uint32_t>(
                  knhv::EptCompositionStatus::Stale));
    const auto invalid = static_cast<std::uint32_t>(
        knhv::EptCompositionStatus::Invalid);
    Check(state, "VMCS02 EPT resolution rejects a null binding",
          knhv::ResolveVmcs02Ept(nullptr, &capabilities, ept12, 1,
                                 ept01, 1, &query).status == invalid);
    Check(state, "VMCS02 EPT resolution rejects null capabilities",
          knhv::ResolveVmcs02Ept(&binding, nullptr, ept12, 1,
                                 ept01, 1, &query).status == invalid);
    Check(state, "VMCS02 EPT resolution rejects a null query",
          knhv::ResolveVmcs02Ept(&binding, &capabilities, ept12, 1,
                                 ept01, 1, nullptr).status == invalid);

    const knhv::VpidLease lease = MakeL2Lease(policy);
    knhv::Vmcs02VpidBinding vpid_binding = {};
    Check(state, "VMCS02 VPID binding creates a distinct L0 namespace",
          knhv::BindVmcs02Vpid(&vmcs12, &lease, &capabilities, &vpid_binding) &&
              knhv::IsVmcs02VpidBindingValid(&vpid_binding, &capabilities) &&
              vpid_binding.l1_vpid == vmcs12.vpid &&
              vpid_binding.l0_vpid == lease.vpid);
    std::uint32_t mapped_vpid = 0;
    Check(state, "VMCS02 VPID lookup honors generation and L1 identity",
          knhv::ResolveVmcs02Vpid(&vpid_binding, &capabilities,
                                  static_cast<std::uint32_t>(vmcs12.vpid),
                                  policy.generation, &mapped_vpid) &&
              mapped_vpid == lease.vpid &&
              knhv::IsVmcs02VpidBindingCompatible(
                  &vmcs12, &lease, &vpid_binding, &capabilities));
}

void CheckVmcs02Failures(TestState& state) {
    knhv::NestedCapabilities capabilities = {};
    knhv::InitializeNestedCapabilities(&capabilities);
    knhv::Vmcs12Model vmcs12 = MakeVmcs12(capabilities);
    knhv::Vmcs02Policy policy = MakePolicy();
    knhv::Vmcs02Image image = {};
    vmcs12.primary_controls &= ~knhv::kVmcs02PrimaryActivateSecondary;
    policy.required_secondary_controls = 0;
    policy.required_primary_controls = 0;
    capabilities.primary_allowed1 &= ~knhv::kVmcs02PrimaryActivateSecondary;
    Check(state, "VMCS02 model rejects a secondary-control dependency",
          knhv::BuildVmcs02Model(&vmcs12, &capabilities, &policy, &image) ==
              knhv::Vmcs02BuildStatus::CapabilityMismatch);

    knhv::InitializeNestedCapabilities(&capabilities);
    vmcs12 = MakeVmcs12(capabilities);
    vmcs12.ept_pointer = 0x5000;
    Check(state, "VMCS02 model rejects an invalid EPTP encoding",
          knhv::BuildVmcs02Model(&vmcs12, &capabilities, &policy, &image) ==
              knhv::Vmcs02BuildStatus::Vmcs12Invalid);

    knhv::InitializeNestedCapabilities(&capabilities);
    vmcs12 = MakeVmcs12(capabilities);
    policy = MakePolicy();
    policy.forbidden_exit_controls = policy.required_exit_controls;
    Check(state, "VMCS02 model rejects contradictory policy controls",
          knhv::BuildVmcs02Model(&vmcs12, &capabilities, &policy, &image) ==
              knhv::Vmcs02BuildStatus::InvalidParameter);

    knhv::InitializeNestedCapabilities(&capabilities);
    vmcs12 = MakeVmcs12(capabilities);
    policy = MakePolicy();
    policy.generation = 0;
    Check(state, "VMCS02 model rejects a zero policy generation",
          knhv::BuildVmcs02Model(&vmcs12, &capabilities, &policy, &image) ==
              knhv::Vmcs02BuildStatus::InvalidParameter);

    knhv::InitializeNestedCapabilities(&capabilities);
    vmcs12 = MakeVmcs12(capabilities);
    policy = MakePolicy();
    vmcs12.guest_cr3 = 1ULL << 52;
    Check(state, "VMCS02 model rejects a guest CR3 outside the PA width",
          knhv::BuildVmcs02Model(&vmcs12, &capabilities, &policy, &image) ==
              knhv::Vmcs02BuildStatus::Vmcs12Invalid);

    knhv::InitializeNestedCapabilities(&capabilities);
    vmcs12 = MakeVmcs12(capabilities);
    policy = MakePolicy();
    policy.ept_pointer = 0;
    Check(state, "VMCS02 model requires an L0 composed EPT02 pointer",
          knhv::BuildVmcs02Model(&vmcs12, &capabilities, &policy, &image) ==
              knhv::Vmcs02BuildStatus::EptCompositionRequired);
}

void CheckVmcs02InputBoundaries(TestState& state) {
    knhv::NestedCapabilities capabilities = {};
    knhv::InitializeNestedCapabilities(&capabilities);
    knhv::Vmcs12Model vmcs12 = MakeVmcs12(capabilities);
    knhv::Vmcs02Policy policy = MakePolicy();
    knhv::Vmcs02Image image = {};
    vmcs12.size = sizeof(vmcs12) - 1U;
    Check(state, "VMCS02 model rejects a truncated VMCS12 view",
          knhv::BuildVmcs02Model(&vmcs12, &capabilities, &policy, &image) ==
              knhv::Vmcs02BuildStatus::Vmcs12Invalid);
    vmcs12 = MakeVmcs12(capabilities);
    policy.size = knhv::kVmcs02MaxStructSize + 1U;
    Check(state, "VMCS02 model rejects an oversized policy contract",
              knhv::BuildVmcs02Model(&vmcs12, &capabilities, &policy, &image) ==
                  knhv::Vmcs02BuildStatus::InvalidParameter);

    knhv::NestedVcpu vcpu = {};
    knhv::InitializeNestedVcpu(&vcpu, &capabilities, nullptr);
    knhv::NestedVmcs12 owned = {};
    owned.allocated = 1;
    owned.region_gpa = 0x8000;
    owned.revision = capabilities.vmx_revision;
    vcpu.vmcs[0] = owned;
    vcpu.current_vmcs_gpa = owned.region_gpa;
    knhv::NestedVmcs12 forged = owned;
    Check(state, "VMCS12 reader rejects a pointer outside the vCPU table",
          !knhv::ReadVmcs12Model(&vcpu, &forged, &vmcs12));

    std::uint64_t next = 0;
    Check(state, "VMCS02 model does not wrap a generation counter",
          !knhv::NextEptGeneration(~0ULL, &next));

    vmcs12 = MakeVmcs12(capabilities);
    policy = MakePolicy();
    Check(state, "VMCS02 image validator binds the composed EPT02 pointer",
          knhv::BuildVmcs02Model(&vmcs12, &capabilities, &policy, &image) ==
              knhv::Vmcs02BuildStatus::Success);
    image.ept_pointer = vmcs12.ept_pointer;
    Check(state, "VMCS02 image validator rejects a raw VMCS12 EPTP",
          !knhv::IsVmcs02ImageValid(&image, &capabilities, &policy));

    vmcs12 = MakeVmcs12(capabilities);
    policy = MakePolicy();
    knhv::Vmcs02EptBinding alias = MakeEptBinding(vmcs12, policy);
    alias.composed_ept_pointer = alias.l1_ept_pointer;
    Check(state, "VMCS02 EPT binding rejects aliased EPT roots",
          !knhv::IsVmcs02EptBindingValid(&alias, &capabilities));
    alias = MakeEptBinding(vmcs12, policy);
    alias.generation = policy.generation + 1U;
    Check(state, "VMCS02 EPT builder rejects a generation mismatch",
          knhv::BuildVmcs02ModelWithEpt(&vmcs12, &capabilities, &policy,
                                        &alias, &image) ==
              knhv::Vmcs02BuildStatus::GenerationMismatch);

    const knhv::VpidLease lease = MakeL2Lease(policy);
    knhv::Vmcs02VpidBinding binding = {};
    Check(state, "VMCS02 VPID binding rejects a shared numeric namespace",
          knhv::BindVmcs02Vpid(&vmcs12, &lease, &capabilities, &binding));
    binding.l0_vpid = binding.l1_vpid;
    Check(state, "VMCS02 VPID validator rejects an aliased L0 identifier",
          !knhv::IsVmcs02VpidBindingValid(&binding, &capabilities));
    binding = {};
    Check(state, "VMCS02 VPID lookup rejects a stale generation",
          knhv::BindVmcs02Vpid(&vmcs12, &lease, &capabilities, &binding));
    std::uint32_t mapped_vpid = 0;
    Check(state, "stale VMCS02 VPID lookup does not publish an identifier",
          !knhv::ResolveVmcs02Vpid(&binding, &capabilities,
                                   static_cast<std::uint32_t>(vmcs12.vpid),
                                   policy.generation + 1U, &mapped_vpid));
}

bool HasOnlyFailureHeader(const knhv::Vmcs02Image& image,
                           knhv::Vmcs02BuildStatus status) {
    return image.size == sizeof(image) && image.version == knhv::kVmcs02ModelVersion &&
           image.status == static_cast<knhv::u32>(status) &&
           image.pin_controls == 0 && image.primary_controls == 0 &&
           image.secondary_controls == 0 && image.entry_controls == 0 &&
           image.exit_controls == 0 && image.exception_bitmap == 0 &&
           image.guest_cr0 == 0 && image.guest_cr3 == 0 && image.guest_cr4 == 0 &&
           image.guest_rip == 0 && image.guest_rsp == 0 && image.guest_rflags == 0 &&
           image.host_cr0 == 0 && image.host_cr3 == 0 && image.host_cr4 == 0 &&
           image.host_rsp == 0 && image.host_rip == 0 && image.ept_pointer == 0 &&
           image.io_bitmap_a == 0 && image.io_bitmap_b == 0 && image.msr_bitmap == 0 &&
           image.generation == 0;
}

void CheckVmcs02CleanFailures(TestState& state) {
    using knhv::Vmcs02BuildStatus;
    knhv::NestedCapabilities capabilities = {};
    knhv::InitializeNestedCapabilities(&capabilities);
    const auto vmcs12 = MakeVmcs12(capabilities);
    const auto policy = MakePolicy();
    const auto binding = MakeEptBinding(vmcs12, policy);
    knhv::Vmcs02Image image = {};
    const auto rebuild = [&] {
        return knhv::BuildVmcs02ModelWithEpt(&vmcs12, &capabilities, &policy,
                                            &binding, &image) == Vmcs02BuildStatus::Success;
    };
    auto bad_host = policy;
    bad_host.host_rsp = 1ULL << 63;
    Check(state, "VMCS02 late host-state failure clears a reused image",
          rebuild() &&
              knhv::BuildVmcs02Model(&vmcs12, &capabilities, &bad_host, &image) ==
                  Vmcs02BuildStatus::AddressInvalid &&
              HasOnlyFailureHeader(image, Vmcs02BuildStatus::AddressInvalid));

    Check(state, "VMCS02 missing EPT binding returns only a failure header",
          rebuild() &&
              knhv::BuildVmcs02ModelWithEpt(&vmcs12, &capabilities, &policy,
                                            nullptr, &image) ==
                  Vmcs02BuildStatus::AddressInvalid &&
              HasOnlyFailureHeader(image, Vmcs02BuildStatus::AddressInvalid));
    auto wrong_binding = binding;
    wrong_binding.generation++;
    Check(state, "VMCS02 stale EPT binding leaves no executable state",
          rebuild() &&
              knhv::BuildVmcs02ModelWithEpt(&vmcs12, &capabilities, &policy,
                                            &wrong_binding, &image) ==
                  Vmcs02BuildStatus::GenerationMismatch &&
              HasOnlyFailureHeader(image, Vmcs02BuildStatus::GenerationMismatch));
    wrong_binding = binding;
    wrong_binding.l1_ept_pointer += knhv::kNestedPageSize;
    Check(state, "VMCS02 unrelated EPT binding clears the staged image",
          rebuild() &&
              knhv::BuildVmcs02ModelWithEpt(&vmcs12, &capabilities, &policy,
                                            &wrong_binding, &image) ==
                  Vmcs02BuildStatus::EptCompositionRequired &&
              HasOnlyFailureHeader(image, Vmcs02BuildStatus::EptCompositionRequired));
    Check(state, "VMCS02 retry can rebuild a complete image after refusal",
          rebuild() && knhv::IsVmcs02ImageValid(&image, &capabilities, &policy) &&
              image.guest_rip == vmcs12.guest_rip &&
              image.ept_pointer == binding.composed_ept_pointer);
}

void CheckVmcs02ImagePolicy(TestState& state) {
    knhv::NestedCapabilities capabilities = {};
    knhv::InitializeNestedCapabilities(&capabilities);
    const auto vmcs12 = MakeVmcs12(capabilities);
    const auto policy = MakePolicy();
    knhv::Vmcs02Image image = {};
    Check(state, "VMCS02 policy comparison starts with a valid image",
          knhv::BuildVmcs02Model(&vmcs12, &capabilities, &policy, &image) ==
              knhv::Vmcs02BuildStatus::Success &&
              knhv::IsVmcs02ImageValid(&image, &capabilities, &policy));
    knhv::u64 knhv::Vmcs02Image::* const l0_fields[] = {
        &knhv::Vmcs02Image::host_cr0, &knhv::Vmcs02Image::host_cr3,
        &knhv::Vmcs02Image::host_cr4, &knhv::Vmcs02Image::host_rsp,
        &knhv::Vmcs02Image::host_rip, &knhv::Vmcs02Image::io_bitmap_a,
        &knhv::Vmcs02Image::io_bitmap_b, &knhv::Vmcs02Image::msr_bitmap,
    };
    for (const auto field : l0_fields) {
        auto changed = image;
        changed.*field ^= 0x1000U;
        Check(state, "VMCS02 validator refuses a different L0 policy field",
              !knhv::IsVmcs02ImageValid(&changed, &capabilities, &policy));
    }
    image.guest_rflags = 0;
    Check(state, "VMCS02 validator rejects a cleared required guest RFLAGS bit",
          !knhv::IsVmcs02ImageValid(&image, &capabilities, &policy));
    image.guest_rflags = 2ULL | (1ULL << 63U);
    auto bad_guest = vmcs12;
    bad_guest.guest_rflags = image.guest_rflags;
    Check(state, "VMCS02 preparation and validation reject reserved guest RFLAGS bits",
          !knhv::IsVmcs02ImageValid(&image, &capabilities, &policy) &&
              !knhv::IsVmcs12ModelValid(&bad_guest, &capabilities));
}

}  // namespace

void RunVmcs02ModelContract(TestState& state) {
    CheckVmcs02Build(state);
    CheckVmcs02Failures(state);
    CheckVmcs02InputBoundaries(state);
    CheckVmcs02CleanFailures(state);
    CheckVmcs02ImagePolicy(state);
}

}  // namespace knhv_tests
