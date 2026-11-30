#include "knhv_native_l2_guest.h"

namespace knhv {
namespace {

constexpr u64 kHardwareCr0 = 0x80010031ULL;
constexpr u64 kHardwareCr4 = 0x2060ULL;
constexpr u64 kSoftwareCr0 = 0x80010001ULL;
constexpr u64 kSoftwareCr4 = 0x20ULL;
constexpr u64 kGuestEfer = 0xD00ULL;

bool FixedBitsAllow(u64 value, u64 fixed0, u64 fixed1) {
    return (value & fixed0) == fixed0 && (value & ~fixed1) == 0;
}

bool IsProbePatValid(u64 pat) {
    if ((pat & 0xFFU) != kEptMemoryTypeWb) return false;
    for (u32 index = 0; index < 8; ++index) {
        const u64 type = (pat >> (index * 8U)) & 0xFFU;
        if (type != 0 && type != 1 && type != 4 && type != 5 && type != 6 && type != 7) return false;
    }
    return true;
}

bool HasProbeContext(const VmxProbeCapabilityObservation& observation,
                     const VmxProbeEptIdentity& identity, const GuestAddressSpace& space,
                     const VmxProbeGuestPageTables& tables) {
    if (identity.session.client_id == 0 || identity.session.generation == 0 ||
        identity.session.reserved != 0 || identity.generation == 0 ||
        ClassifyVmxProbeCapabilityGaps(observation.sample, observation.timer, observation.address,
            identity.generation, identity.logical_index) != 0 ||
        space.max_physical_address_bits != observation.address.physical_bits ||
        space.cpl != 0 || space.efer != kGuestEfer ||
        (space.cr0 != kSoftwareCr0 && space.cr0 != kHardwareCr0) ||
        (space.cr4 != kSoftwareCr4 && space.cr4 != kHardwareCr4) ||
        (space.rflags != 0 && space.rflags != 2) ||
        space.policy != GuestAccessPolicy::InspectOnly || space.supports_la57 ||
        space.supports_1gb_pages || !VerifyVmxProbeGuestTranslations(space, tables)) return false;
    const auto& sample = observation.sample;
    return FixedBitsAllow(kHardwareCr0, sample.cr0_fixed0, sample.cr0_fixed1) &&
           FixedBitsAllow(kHardwareCr4, sample.cr4_fixed0, sample.cr4_fixed1);
}

void Add(NativeL2GuestPlan& plan, u32 field, u64 value) {
    plan.fields[plan.count++] = {field, value};
}

void AddSegments(NativeL2GuestPlan& plan) {
    constexpr u32 selectors[] = {kVmcsFieldGuestEsSelector, kVmcsFieldGuestCsSelector,
        kVmcsFieldGuestSsSelector, kVmcsFieldGuestDsSelector, kVmcsFieldGuestFsSelector,
        kVmcsFieldGuestGsSelector, kVmcsFieldGuestLdtrSelector, kVmcsFieldGuestTrSelector};
    constexpr u32 bases[] = {kVmcsFieldGuestEsBase, kVmcsFieldGuestCsBase,
        kVmcsFieldGuestSsBase, kVmcsFieldGuestDsBase, kVmcsFieldGuestFsBase,
        kVmcsFieldGuestGsBase, kVmcsFieldGuestLdtrBase, kVmcsFieldGuestTrBase};
    constexpr u32 limits[] = {kVmcsFieldGuestEsLimit, kVmcsFieldGuestCsLimit,
        kVmcsFieldGuestSsLimit, kVmcsFieldGuestDsLimit, kVmcsFieldGuestFsLimit,
        kVmcsFieldGuestGsLimit, kVmcsFieldGuestLdtrLimit, kVmcsFieldGuestTrLimit};
    constexpr u32 access[] = {kVmcsFieldGuestEsArBytes, kVmcsFieldGuestCsArBytes,
        kVmcsFieldGuestSsArBytes, kVmcsFieldGuestDsArBytes, kVmcsFieldGuestFsArBytes,
        kVmcsFieldGuestGsArBytes, kVmcsFieldGuestLdtrArBytes, kVmcsFieldGuestTrArBytes};
    for (u32 index = 0; index < 8; ++index) {
        const bool code = index == 1;
        const bool ldtr = index == 6;
        const bool tr = index == 7;
        Add(plan, selectors[index], code ? 8 : ldtr ? 0 : tr ? 0x18 : 0x10);
        Add(plan, bases[index], 0);
        Add(plan, limits[index], ldtr ? 0 : tr ? 0x67 : 0xFFFFFFFFULL);
        Add(plan, access[index], code ? 0xA09B : ldtr ? 0x10000 : tr ? 0x8B : 0xC093);
    }
}

}  // namespace

bool BuildNativeL2GuestPlan(const VmxProbeCapabilityObservation& observation,
                           const VmxProbeEptIdentity& identity, const GuestAddressSpace& source_space,
                           const VmxProbeGuestPageTables& guest_tables, u64 entry_rip, u64 native_pat,
                           NativeL2GuestPlan& plan) {
    plan = {};
    if ((entry_rip != kNativeL2LaunchRip && entry_rip != kNativeL2ResumeRip) ||
        !IsProbePatValid(native_pat) || !HasProbeContext(observation, identity, source_space, guest_tables)) {
        return false;
    }
    plan.hardware_space = source_space;
    plan.hardware_space.cr0 = kHardwareCr0;
    plan.hardware_space.cr4 = kHardwareCr4;
    plan.hardware_space.rflags = 2;
    AddSegments(plan);
    Add(plan, kVmcsFieldGuestCr0, kHardwareCr0);
    Add(plan, kVmcsFieldGuestCr3, source_space.cr3);
    Add(plan, kVmcsFieldGuestCr4, kHardwareCr4);
    Add(plan, kVmcsFieldGuestDr7, 0x400);
    Add(plan, kVmcsFieldGuestRsp, kVmxProbeStackGpa + kEptPageSize - 16U);
    Add(plan, kVmcsFieldGuestRip, entry_rip);
    Add(plan, kVmcsFieldGuestRflags, 2);
    Add(plan, kVmcsFieldGuestPendingDebugExceptions, 0);
    Add(plan, kVmcsFieldGuestVmcsLinkPointer, ~u64{0});
    Add(plan, kVmcsFieldGuestDebugctl, 0);
    Add(plan, kVmcsFieldGuestPat, native_pat);
    Add(plan, kVmcsFieldGuestEfer, kGuestEfer);
    Add(plan, kVmcsFieldGuestGdtrBase, 0);
    Add(plan, kVmcsFieldGuestIdtrBase, 0);
    Add(plan, kVmcsFieldGuestGdtrLimit, 0);
    Add(plan, kVmcsFieldGuestIdtrLimit, 0);
    Add(plan, kVmcsFieldGuestInterruptibilityInfo, 0);
    Add(plan, kVmcsFieldGuestActivityState, 0);
    Add(plan, kVmcsFieldGuestSmBase, 0);
    Add(plan, kVmcsFieldGuestSysenterCs, 0);
    Add(plan, kVmcsFieldGuestSysenterEsp, 0);
    Add(plan, kVmcsFieldGuestSysenterEip, 0);
    return true;
}

}  // namespace knhv
