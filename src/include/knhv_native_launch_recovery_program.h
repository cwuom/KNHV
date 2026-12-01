#pragma once

#include "knhv_native_launch_retarget.h"
#include "knhv_vmx_capability.h"

namespace knhv {
constexpr u32 kNativeLaunchRecoveryFieldCapacity = 128;
enum class NativeLaunchRecoveryProgramStatus : u32 {
    Success, InvalidInput, InvalidSource, UnsupportedControl, Capacity,
    InvalidPlan, Identity, Disallowed, Write, Read, Readback
};
struct NativeLaunchRecoveryProgramInput {
    const VmxCapabilitySample* capabilities = nullptr;
    const NativeLaunchSnapshot* prepared = nullptr;
    u64 guest_rip = 0, guest_rsp = 0, host_rip = 0, host_rsp = 0, msr_bitmap = 0;
    u32 linear_bits = 0, physical_bits = 0;
};
struct NativeLaunchRecoveryProgram {
    NativeLaunchField fields[kNativeLaunchRecoveryFieldCapacity]{};
    u32 count = 0, written = 0, verified = 0, failure_field = ~u32{0};
    NativeLaunchRecoveryProgramStatus status = NativeLaunchRecoveryProgramStatus::InvalidInput;
    bool planned = false, ready = false;
};
namespace native_launch_recovery_program_detail {
using Status = NativeLaunchRecoveryProgramStatus;
using V = NativeLaunchValue;
constexpr u64 kEntryRequired = (1ULL << 2) | (1ULL << 9) | (1ULL << 14) | (1ULL << 15);
constexpr u64 kExitRequired = (1ULL << 2) | (1ULL << 9) | (1ULL << 19) | (1ULL << 21);
// legacy ignored bits must survive normalization without enabling dependent features
constexpr u64 kPinSupported = 0x1F, kEntrySupported = 0xD3FF, kExitSupported = 0x3FEFFF;
constexpr u64 kPrimarySupported = 0xFFFFFFFFULL &
    ~((1ULL << 0) | (1ULL << 21) | (1ULL << 22) | (1ULL << 25) | (1ULL << 27));
constexpr u64 kSecondarySupported = (1ULL << 2) | (1ULL << 3) | (1ULL << 6) |
    (1ULL << 11) | (1ULL << 12) | (1ULL << 16) | (1ULL << 20) | (1ULL << 25) |
    (1ULL << 26) | (1ULL << 30);
constexpr u32 kHostFields[] = {
    kVmcsFieldHostEsSelector, kVmcsFieldHostCsSelector, kVmcsFieldHostSsSelector,
    kVmcsFieldHostDsSelector, kVmcsFieldHostFsSelector, kVmcsFieldHostGsSelector,
    kVmcsFieldHostTrSelector, kVmcsFieldHostFsBase, kVmcsFieldHostGsBase,
    kVmcsFieldHostTrBase, kVmcsFieldHostGdtrBase, kVmcsFieldHostIdtrBase,
    kVmcsFieldHostPat, kVmcsFieldHostEfer, kVmcsFieldHostSysenterCs,
    kVmcsFieldHostCr0, kVmcsFieldHostCr3, kVmcsFieldHostCr4,
    kVmcsFieldHostSysenterEsp, kVmcsFieldHostSysenterEip, kVmcsFieldHostRsp, kVmcsFieldHostRip
};
constexpr u32 kZeroFields[] = {
    kVmcsFieldPageFaultErrorCodeMask, kVmcsFieldPageFaultErrorCodeMatch,
    kVmcsFieldCr3TargetCount, kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount,
    kVmcsFieldVmentryMsrLoadCount, kVmcsFieldVmentryIntrInfo, kVmcsFieldVmentryExceptionErrorCode,
    kVmcsFieldVmentryInstructionLength, kVmcsFieldTscOffset, kVmcsFieldCr0GuestHostMask,
    kVmcsFieldCr4GuestHostMask, kVmcsFieldGuestDebugctl, kVmcsFieldGuestActivityState,
    kVmcsFieldGuestPendingDebugExceptions
};
constexpr u32 kControlFieldCount = 4, kGuestSegmentFieldCount = 4 * kNativeLaunchSegments;
constexpr u32 kGuestRootFieldCount = 7, kGuestTableFieldCount = 7, kGuestEntryFieldCount = 7;
constexpr u32 kBaseFieldCount = sizeof(kHostFields) / sizeof(u32) + sizeof(kZeroFields) / sizeof(u32) +
    kControlFieldCount + kGuestSegmentFieldCount + kGuestRootFieldCount + kGuestTableFieldCount + kGuestEntryFieldCount;
static_assert(kBaseFieldCount + 5 <= kNativeLaunchRecoveryFieldCapacity);
inline bool Fail(NativeLaunchRecoveryProgram& p, Status status, u32 field = ~u32{0}) {
    p.ready = false; p.status = status; p.failure_field = field; return false;
}
inline bool Get(const NativeLaunchSnapshot& s, u32 field, u64& value) {
    if (!s.ready || s.root_count == 0 || s.root_count > kNativeLaunchRootCapacity) return false;
    bool found = false;
    for (u32 i = 0; i < s.root_count; ++i) if (s.root[i].field == field) {
        if (found) return false;
        value = s.root[i].value; found = true;
    }
    return found;
}
inline bool Get(const NativeLaunchRecoveryProgram& p, u32 field, u64& value) {
    for (u32 i = 0; i < p.count && i < kNativeLaunchRecoveryFieldCapacity; ++i)
        if (p.fields[i].field == field) { value = p.fields[i].value; return true; }
    return false;
}
inline bool Put(NativeLaunchRecoveryProgram& p, u32 field, u64 value) {
    if (p.count == kNativeLaunchRecoveryFieldCapacity) return Fail(p, Status::Capacity, field);
    for (u32 i = 0; i < p.count; ++i) if (p.fields[i].field == field) return Fail(p, Status::InvalidSource, field);
    p.fields[p.count++] = {field, value}; return true;
}
inline bool Canonical(u64 value) { return cet_supervisor_detail::Canonical(value, 48); }
inline bool Address(u64 value) { return value != 0 && Canonical(value) && (value >> 63) != 0; }
inline bool Pat(u64 value) {
    for (u32 i = 0; i < 8; ++i, value >>= 8) {
        const u64 type = value & 0xFFU;
        if (type > 7 || type == 2 || type == 3) return false;
    }
    return true;
}
inline bool Controls(const VmxCapabilitySample& caps, NativeLaunchRecoveryProgram& p) {
    struct Control { const VmxControlCapability* capability; u32 field; u64 wanted, supported; };
    const Control controls[] = {
        {&caps.pin_controls, kVmcsFieldPinControls, 8, kPinSupported},
        {&caps.primary_controls, kVmcsFieldPrimaryControls, 0, kPrimarySupported},
        {&caps.entry_controls, kVmcsFieldEntryControls, kEntryRequired, kEntrySupported},
        {&caps.exit_controls, kVmcsFieldExitControls, kExitRequired, kExitSupported}
    };
    for (const auto& c : controls) {
        u64 value = 0;
        if (!NormalizeVmxControlValue(c.capability, c.wanted, &value) || (value & ~c.supported) != 0)
            return Fail(p, Status::UnsupportedControl, c.field);
        if (!Put(p, c.field, value)) return false;
    }
    u64 primary = 0, secondary = 0;
    if (!Get(p, kVmcsFieldPrimaryControls, primary)) return false;
    if ((primary & kVmxPrimaryActivateSecondary) != 0) {
        if (!NormalizeVmxControlValue(&caps.secondary_controls, 0, &secondary) ||
            (secondary & ~kSecondarySupported) != 0) return Fail(p, Status::UnsupportedControl, kVmcsFieldSecondaryControls);
        if (!Put(p, kVmcsFieldSecondaryControls, secondary)) return false;
        if ((secondary & (1ULL << 20)) != 0 && !Put(p, kVmcsFieldXssExitingBitmap, 0)) return false;
        if ((secondary & kVmxSecondaryEnableTscScaling) != 0 && !Put(p, kVmcsFieldTscMultiplier, 1ULL << 48)) return false;
    }
    return (primary & kVmxPrimaryActivateTertiary) == 0 || Put(p, kVmcsFieldTertiaryControls, 0);
}
inline bool SourceValid(const NativeLaunchRecoveryProgramInput& in, NativeLaunchRecoveryProgram& p) {
    const auto& s = *in.prepared; const auto& caps = *in.capabilities;
    if (!s.ready || s.root_count == 0 || s.root_count > kNativeLaunchRootCapacity ||
        s.Get(V::Cpu) != caps.logical_index || s.Get(V::LinearBits) != in.linear_bits ||
        s.Get(V::PhysicalBits) != in.physical_bits || s.Get(V::GdtLimit) > 0xFFFF ||
        s.segments[6].selector != 0 || s.segments[7].limit != 0x67 || s.segments[7].ar != 0x8B ||
        (s.Get(V::SCet) & 1U) != 0) return Fail(p, Status::InvalidSource);
    for (u32 i = 0; i < s.root_count; ++i)
        for (u32 j = 0; j < i; ++j) if (s.root[i].field == s.root[j].field) return Fail(p, Status::InvalidSource, s.root[i].field);
    u64 value = 0;
    for (const auto field : kNativeLaunchRootBaseFields)
        if (!Get(s, field, value)) return Fail(p, Status::InvalidSource, field);
    constexpr u32 empty[] = {kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount,
        kVmcsFieldVmentryMsrLoadCount, kVmcsFieldVmentryIntrInfo};
    for (const auto field : empty)
        if (!Get(s, field, value) || value != 0) return Fail(p, Status::InvalidSource, field);
    const auto& cs = s.segments[1]; const auto& tr = s.segments[7];
    if (!native_launch_retarget_detail::SegmentValid(cs, 1) ||
        !native_launch_retarget_detail::SegmentValid(tr, 7) || cs.base != 0 ||
        static_cast<u64>(cs.selector & 0xFFF8U) + 7 > s.Get(V::GdtLimit) ||
        static_cast<u64>(tr.selector & 0xFFF8U) + 15 > s.Get(V::GdtLimit) ||
        !Get(s, kVmcsFieldHostCsSelector, value) || value != cs.selector || (value & 7U) != 0 ||
        !Get(s, kVmcsFieldHostTrSelector, value) || value != tr.selector || value == 0 || (value & 7U) != 0 ||
        !Get(s, kVmcsFieldHostTrBase, value) || value != tr.base || !Address(value) ||
        !Get(s, kVmcsFieldHostGdtrBase, value) || value != s.Get(V::GdtBase)) return Fail(p, Status::InvalidSource);
    for (const auto field : kHostFields) {
        if (!Get(s, field, value)) return Fail(p, Status::InvalidSource, field);
        if (((field >> 13) & 3U) == 0 && (value > 0xFFFF || (value & 7U) != 0)) return Fail(p, Status::InvalidSource, field);
    }
    return true;
}
inline bool RootState(const NativeLaunchRecoveryProgramInput& in, NativeLaunchRecoveryProgram& p) {
    const auto& s = *in.prepared; const auto& c = *in.capabilities;
    u64 cr0 = 0, cr3 = 0, cr4 = 0, efer = 0, pat = 0;
    if (!Get(s, kVmcsFieldHostCr0, cr0) || !Get(s, kVmcsFieldHostCr3, cr3) || !Get(s, kVmcsFieldHostCr4, cr4) ||
        !Get(s, kVmcsFieldHostEfer, efer) || !Get(s, kVmcsFieldHostPat, pat)) return Fail(p, Status::InvalidSource);
    const u64 physical = ((1ULL << in.physical_bits) - 1) & ~0xFFFULL;
    const u64 low = (cr4 & (1ULL << 17)) != 0 ? 0xFFFULL : 0x18ULL;
    if ((cr0 & c.cr0_fixed0) != c.cr0_fixed0 || (cr0 & ~c.cr0_fixed1) != 0 ||
        (cr4 & c.cr4_fixed0) != c.cr4_fixed0 || (cr4 & ~c.cr4_fixed1) != 0 ||
        (cr0 & 0x80000001ULL) != 0x80000001ULL || (cr0 & 0xCU) != 0 ||
        (cr4 & 0x2020U) != 0x2020U || (cr4 & ((1ULL << 12) | (1ULL << 23))) != 0 ||
        (cr3 & physical) == 0 || (cr3 & ~(physical | low)) != 0 ||
        (efer & 0x500U) != 0x500U || (efer & ~0xD01ULL) != 0 || !Pat(pat)) return Fail(p, Status::InvalidSource);
    return Put(p, kVmcsFieldGuestCr0, cr0) && Put(p, kVmcsFieldGuestCr3, cr3) &&
        Put(p, kVmcsFieldGuestCr4, cr4) && Put(p, kVmcsFieldCr0ReadShadow, cr0) &&
        Put(p, kVmcsFieldCr4ReadShadow, cr4) && Put(p, kVmcsFieldGuestEfer, efer) && Put(p, kVmcsFieldGuestPat, pat);
}
inline bool Host(const NativeLaunchRecoveryProgramInput& in, NativeLaunchRecoveryProgram& p) {
    for (const auto field : kHostFields) {
        u64 value = 0;
        if (!Get(*in.prepared, field, value)) return Fail(p, Status::InvalidSource, field);
        if (field == kVmcsFieldHostRip) value = in.host_rip;
        if (field == kVmcsFieldHostRsp) value = in.host_rsp;
        if (((field >= kVmcsFieldHostFsBase && field <= kVmcsFieldHostIdtrBase) ||
             field == kVmcsFieldHostSysenterEsp || field == kVmcsFieldHostSysenterEip) && !Canonical(value))
            return Fail(p, Status::InvalidSource, field);
        if (field == kVmcsFieldHostSysenterCs && value > 0xFFFFFFFFULL) return Fail(p, Status::InvalidSource, field);
        if (!Put(p, field, value)) return false;
    }
    return true;
}
inline bool GuestSegments(const NativeLaunchRecoveryProgramInput& in, NativeLaunchRecoveryProgram& p) {
    const auto& s = *in.prepared;
    for (u32 i = 0; i < 8; ++i) {
        const auto& seg = s.segments[i];
        const u64 selector = i == 1 || i == 7 ? seg.selector : 0;
        const u64 limit = i == 1 || i == 7 ? seg.limit : 0;
        const u64 ar = i == 1 || i == 7 ? seg.ar : 0x10000;
        u64 base = i == 7 ? seg.base : 0;
        if ((i == 4 && !Get(s, kVmcsFieldHostFsBase, base)) ||
            (i == 5 && !Get(s, kVmcsFieldHostGsBase, base))) return Fail(p, Status::InvalidSource);
        if (!Put(p, kVmcsFieldGuestEsSelector + i * 2, selector) ||
            !Put(p, kVmcsFieldGuestEsLimit + i * 2, limit) ||
            !Put(p, kVmcsFieldGuestEsArBytes + i * 2, ar) ||
            !Put(p, kVmcsFieldGuestEsBase + i * 2, base)) return false;
    }
    u64 gdt = 0, idt = 0, syscs = 0, syssp = 0, sysip = 0;
    if (!Get(s, kVmcsFieldHostGdtrBase, gdt) || !Get(s, kVmcsFieldHostIdtrBase, idt) ||
        !Get(s, kVmcsFieldHostSysenterCs, syscs) || !Get(s, kVmcsFieldHostSysenterEsp, syssp) ||
        !Get(s, kVmcsFieldHostSysenterEip, sysip)) return Fail(p, Status::InvalidSource);
    return Put(p, kVmcsFieldGuestGdtrBase, gdt) && Put(p, kVmcsFieldGuestGdtrLimit, s.Get(V::GdtLimit)) &&
        Put(p, kVmcsFieldGuestIdtrBase, idt) && Put(p, kVmcsFieldGuestIdtrLimit, 0xFFF) &&
        Put(p, kVmcsFieldGuestSysenterCs, syscs) && Put(p, kVmcsFieldGuestSysenterEsp, syssp) &&
        Put(p, kVmcsFieldGuestSysenterEip, sysip);
}
inline bool BaseField(u32 field) {
    for (const auto item : kHostFields) if (field == item) return true;
    for (const auto item : kZeroFields) if (field == item) return true;
    if ((field >= kVmcsFieldGuestEsSelector && field <= kVmcsFieldGuestTrSelector && (field & 1U) == 0) ||
        (field >= kVmcsFieldGuestEsLimit && field <= kVmcsFieldGuestTrArBytes && (field & 1U) == 0) ||
        (field >= kVmcsFieldGuestEsBase && field <= kVmcsFieldGuestIdtrBase && (field & 1U) == 0)) return true;
    constexpr u32 extra[] = {kVmcsFieldPinControls, kVmcsFieldPrimaryControls, kVmcsFieldEntryControls,
        kVmcsFieldExitControls, kVmcsFieldGuestCr0, kVmcsFieldGuestCr3, kVmcsFieldGuestCr4,
        kVmcsFieldCr0ReadShadow, kVmcsFieldCr4ReadShadow, kVmcsFieldGuestEfer, kVmcsFieldGuestPat,
        kVmcsFieldGuestSysenterCs, kVmcsFieldGuestSysenterEsp, kVmcsFieldGuestSysenterEip,
        kVmcsFieldExceptionBitmap, kVmcsFieldGuestVmcsLinkPointer, kVmcsFieldGuestDr7,
        kVmcsFieldGuestRsp, kVmcsFieldGuestRip, kVmcsFieldGuestRflags, kVmcsFieldGuestInterruptibilityInfo};
    for (const auto item : extra) if (field == item) return true;
    return false;
}
inline bool Equal(const NativeLaunchRecoveryProgram& p, u32 field, u64 expected) {
    u64 value = 0; return Get(p, field, value) && value == expected;
}
inline bool ProtocolValid(const NativeLaunchRecoveryProgram& p) {
    u64 pin = 0, primary = 0, secondary = 0, entry = 0, exit = 0;
    if (!Get(p, kVmcsFieldPinControls, pin) || (pin & 8U) == 0 || (pin & ~kPinSupported) != 0 ||
        !Get(p, kVmcsFieldPrimaryControls, primary) || (primary & ~kPrimarySupported) != 0 ||
        !Get(p, kVmcsFieldEntryControls, entry) || (entry & kEntryRequired) != kEntryRequired || (entry & ~kEntrySupported) != 0 ||
        !Get(p, kVmcsFieldExitControls, exit) || (exit & kExitRequired) != kExitRequired || (exit & ~kExitSupported) != 0) return false;
    if ((primary & kVmxPrimaryActivateSecondary) != 0 &&
        (!Get(p, kVmcsFieldSecondaryControls, secondary) || (secondary & ~kSecondarySupported) != 0)) return false;
    for (const auto field : kZeroFields) if (!Equal(p, field, 0)) return false;
    constexpr NativeLaunchField fixed[] = {
        {kVmcsFieldGuestVmcsLinkPointer, ~u64{0}}, {kVmcsFieldGuestDr7, 0x400},
        {kVmcsFieldGuestRflags, 2}, {kVmcsFieldGuestInterruptibilityInfo, 8},
        {kVmcsFieldExceptionBitmap, 0xFFFFFFFF}, {kVmcsFieldGuestTrLimit, 0x67},
        {kVmcsFieldGuestTrArBytes, 0x8B}
    };
    for (const auto& f : fixed) if (!Equal(p, f.field, f.value)) return false;
    constexpr u32 pairs[][2] = {
        {kVmcsFieldGuestCr0, kVmcsFieldHostCr0}, {kVmcsFieldGuestCr3, kVmcsFieldHostCr3},
        {kVmcsFieldGuestCr4, kVmcsFieldHostCr4}, {kVmcsFieldGuestPat, kVmcsFieldHostPat},
        {kVmcsFieldGuestEfer, kVmcsFieldHostEfer}, {kVmcsFieldCr0ReadShadow, kVmcsFieldGuestCr0},
        {kVmcsFieldCr4ReadShadow, kVmcsFieldGuestCr4}, {kVmcsFieldGuestCsSelector, kVmcsFieldHostCsSelector},
        {kVmcsFieldGuestTrSelector, kVmcsFieldHostTrSelector}, {kVmcsFieldGuestTrBase, kVmcsFieldHostTrBase}
    };
    u64 value = 0;
    for (const auto& pair : pairs) if (!Get(p, pair[1], value) || !Equal(p, pair[0], value)) return false;
    constexpr u32 addresses[] = {kVmcsFieldGuestRip, kVmcsFieldHostRip, kVmcsFieldGuestRsp, kVmcsFieldHostRsp};
    for (const auto field : addresses) {
        if (!Get(p, field, value) || !Address(value) ||
            ((field == kVmcsFieldGuestRsp || field == kVmcsFieldHostRsp) && (value & 15U) != 0)) return false;
    }
    for (u32 i = 0; i < kNativeLaunchSegments; ++i) if (i != 1 && i != 7) {
        if (!Equal(p, kVmcsFieldGuestEsSelector + i * 2, 0) ||
            !Equal(p, kVmcsFieldGuestEsLimit + i * 2, 0) || !Equal(p, kVmcsFieldGuestEsArBytes + i * 2, 0x10000)) return false;
    }
    return true;
}
inline bool PlanValid(const NativeLaunchRecoveryProgram& p) {
    if (!p.planned || p.count < 90 || p.count > kNativeLaunchRecoveryFieldCapacity || p.written != 0 || p.verified != 0) return false;
    u64 primary = 0, secondary = 0;
    if (!Get(p, kVmcsFieldPrimaryControls, primary)) return false;
    const bool secondary_active = (primary & kVmxPrimaryActivateSecondary) != 0;
    if (secondary_active && !Get(p, kVmcsFieldSecondaryControls, secondary)) return false;
    u32 optional = 0, base = 0;
    for (u32 i = 0; i < p.count; ++i) {
        const auto& f = p.fields[i];
        const u32 width = (f.field >> 13) & 3U;
        if ((width == 0 && f.value > 0xFFFFU) || (width == 2 && f.value > 0xFFFFFFFFULL)) return false;
        for (u32 j = 0; j < i; ++j) if (p.fields[j].field == f.field) return false;
        if (BaseField(f.field)) { ++base; continue; }
        const bool allowed = (f.field == kVmcsFieldSecondaryControls && secondary_active) ||
            (f.field == kVmcsFieldTertiaryControls && (primary & kVmxPrimaryActivateTertiary) != 0 && f.value == 0) ||
            (f.field == kVmcsFieldXssExitingBitmap && secondary_active && (secondary & (1ULL << 20)) != 0 && f.value == 0) ||
            (f.field == kVmcsFieldTscMultiplier && secondary_active && (secondary & kVmxSecondaryEnableTscScaling) != 0 && f.value == (1ULL << 48)) ||
            (f.field == kVmcsFieldMsrBitmap && (primary & (1ULL << 28)) != 0);
        if (!allowed) return false;
        ++optional;
    }
    const u32 expected_optional = (secondary_active ? 1U : 0U) + ((primary & kVmxPrimaryActivateTertiary) != 0 ? 1U : 0U) +
        ((secondary & (1ULL << 20)) != 0 ? 1U : 0U) + ((secondary & kVmxSecondaryEnableTscScaling) != 0 ? 1U : 0U) +
        ((primary & (1ULL << 28)) != 0 ? 1U : 0U);
    return base == kBaseFieldCount && optional == expected_optional && ProtocolValid(p);
}
} // namespace native_launch_recovery_program_detail

inline bool BuildNativeLaunchRecoveryProgram(const NativeLaunchRecoveryProgramInput& in,
                                            NativeLaunchRecoveryProgram& plan) {
    using namespace native_launch_recovery_program_detail;
    plan.count = plan.written = plan.verified = 0; plan.failure_field = ~u32{0};
    plan.planned = plan.ready = false; plan.status = Status::InvalidInput;
    if (!IsVmxCapabilitySampleUsable(in.capabilities) || in.prepared == nullptr ||
        (in.linear_bits != 48 && in.linear_bits != 57) || in.physical_bits < 32 || in.physical_bits > 52 ||
        !Address(in.guest_rip) || !Address(in.guest_rsp) || !Address(in.host_rip) || !Address(in.host_rsp) ||
        ((in.guest_rsp | in.host_rsp) & 15U) != 0) return false;
    bool success = SourceValid(in, plan) && Controls(*in.capabilities, plan) && RootState(in, plan) &&
        Host(in, plan) && GuestSegments(in, plan);
    for (const auto field : kZeroFields) if (success) success = Put(plan, field, 0);
    if (success) success = Put(plan, kVmcsFieldExceptionBitmap, 0xFFFFFFFF) &&
        Put(plan, kVmcsFieldGuestVmcsLinkPointer, ~u64{0}) && Put(plan, kVmcsFieldGuestDr7, 0x400) &&
        Put(plan, kVmcsFieldGuestRsp, in.guest_rsp) && Put(plan, kVmcsFieldGuestRip, in.guest_rip) &&
        Put(plan, kVmcsFieldGuestRflags, 2) && Put(plan, kVmcsFieldGuestInterruptibilityInfo, 8);
    u64 primary = 0;
    if (success && Get(plan, kVmcsFieldPrimaryControls, primary) && (primary & (1ULL << 28)) != 0) {
        const u64 limit = (1ULL << in.physical_bits) - 1;
        success = in.msr_bitmap != 0 && (in.msr_bitmap & 0xFFFU) == 0 && in.msr_bitmap <= limit - 0xFFF &&
            Put(plan, kVmcsFieldMsrBitmap, in.msr_bitmap);
        if (!success) Fail(plan, Status::InvalidInput, kVmcsFieldMsrBitmap);
    }
    if (!success) { plan.count = 0; return false; }
    plan.planned = true;
    if (!PlanValid(plan)) { plan.planned = false; plan.count = 0; return Fail(plan, Status::InvalidPlan); }
    plan.status = Status::Success; return true;
}
template<class Ops>
bool ProgramNativeLaunchRecovery(Ops& ops, NativeLaunchRecoveryProgram& plan) {
    using namespace native_launch_recovery_program_detail;
    plan.ready = false;
    if (!PlanValid(plan)) return Fail(plan, Status::InvalidPlan);
    if (!ops.Identity()) return Fail(plan, Status::Identity);
    for (u32 i = 0; i < plan.count; ++i) {
        const auto& field = plan.fields[i];
        if (!ops.Identity()) return Fail(plan, Status::Identity, field.field);
        if (!ops.Allows(field.field, field.value)) return Fail(plan, Status::Disallowed, field.field);
        if (!ops.Identity()) return Fail(plan, Status::Identity, field.field);
    }
    for (u32 i = 0; i < plan.count; ++i) {
        const auto& field = plan.fields[i]; u64 actual = 0;
        if (!ops.Identity()) return Fail(plan, Status::Identity, field.field);
        if (!ops.Write(field.field, field.value)) return Fail(plan, Status::Write, field.field);
        ++plan.written;
        if (!ops.Identity()) return Fail(plan, Status::Identity, field.field);
        if (!ops.Identity()) return Fail(plan, Status::Identity, field.field);
        if (!ops.Read(field.field, actual)) return Fail(plan, Status::Read, field.field);
        if (!ops.Identity()) return Fail(plan, Status::Identity, field.field);
        if (actual != field.value) return Fail(plan, Status::Readback, field.field);
        ++plan.verified;
    }
    if (!ops.Identity()) return Fail(plan, Status::Identity);
    plan.status = Status::Success; plan.failure_field = ~u32{0}; plan.ready = true; return true;
}
} // namespace knhv
