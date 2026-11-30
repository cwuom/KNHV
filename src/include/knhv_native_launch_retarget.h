#pragma once

#include "knhv_nested.h"
#include "knhv_cet_user_state.h"
#include "knhv_cet_supervisor_state.h"
#include "knhv_xstate_transition.h"

namespace knhv {
enum class NativeLaunchValue : u32 {
    Owner, Vmcs, Cpu, LinearBits, PhysicalBits, Cr0, Cr3, Cr4, Efer, Pat,
    FsBase, GsBase, KernelGs, Dr7, Debugctl, Xcr0, Xss, SCet, Pl0, Pl1,
    Pl2, Ist, UCet, Pl3, Pt, Xfd, XfdError, SysenterCs, SysenterEsp,
    SysenterEip, GdtBase, GdtLimit, IdtBase, IdtLimit, Count
};
enum NativeLaunchFeature : u32 {
    NativeLaunchXsave = 1, NativeLaunchXsaves = 2, NativeLaunchCet = 4,
    NativeLaunchUserShadow = 8, NativeLaunchUserIbt = 16,
    NativeLaunchXfd = 32, NativeLaunchPt = 64,
    NativeLaunchCetSImage = 128, NativeLaunchCetUImage = 256
};
enum class NativeLaunchRetargetFailure : u32 {
    None, Identity, Capture, InvalidState, StaleRoot, PlanCapacity,
    Write, Readback, Commit
};
constexpr u32 kNativeLaunchSegments = 8, kNativeLaunchIdtWords = 512;
constexpr u32 kNativeLaunchRootCapacity = 48, kNativeLaunchPlanCapacity = 80;
struct NativeLaunchSegment {
    u64 base = 0, descriptor[2]{};
    u32 limit = 0, ar = 0;
    u16 selector = 0;
};
struct NativeLaunchField { u32 field = 0; u64 value = 0; };
struct NativeLaunchSnapshot {
    u64 values[static_cast<u32>(NativeLaunchValue::Count)]{};
    NativeLaunchSegment segments[kNativeLaunchSegments]{};
    u64 prepared_descriptors[kNativeLaunchSegments][2]{};
    u64 idt[kNativeLaunchIdtWords]{}, tss_ist[7]{};
    NativeLaunchField root[kNativeLaunchRootCapacity]{};
    u64 debugctl_mask = 0;
    u32 features = 0, root_count = 0, idt_words = 0, cpu_linear_bits = 48;
    NativeLaunchRetargetFailure failure = NativeLaunchRetargetFailure::None;
    u32 failure_index = 0;
    bool ready = false;
    u64 Get(NativeLaunchValue value) const { return values[static_cast<u32>(value)]; }
    void Set(NativeLaunchValue value, u64 data) { values[static_cast<u32>(value)] = data; }
};
struct NativeLaunchRetargetPlan {
    NativeLaunchField fields[kNativeLaunchPlanCapacity]{};
    u64 frame = 0, thunk = 0, flags = 0;
    u32 count = 0, verified = 0;
    NativeLaunchRetargetFailure failure = NativeLaunchRetargetFailure::None;
    u32 failure_index = 0;
    bool ready = false;
};

constexpr u32 kNativeLaunchRootBaseFields[] = {
    kVmcsFieldHostCr0, kVmcsFieldHostCr3, kVmcsFieldHostCr4,
    kVmcsFieldHostCsSelector, kVmcsFieldHostSsSelector, kVmcsFieldHostDsSelector,
    kVmcsFieldHostEsSelector, kVmcsFieldHostFsSelector, kVmcsFieldHostGsSelector,
    kVmcsFieldHostTrSelector, kVmcsFieldHostFsBase, kVmcsFieldHostGsBase,
    kVmcsFieldHostTrBase, kVmcsFieldHostGdtrBase, kVmcsFieldHostIdtrBase,
    kVmcsFieldHostEfer, kVmcsFieldHostPat, kVmcsFieldHostSysenterCs,
    kVmcsFieldHostSysenterEsp, kVmcsFieldHostSysenterEip, kVmcsFieldHostRsp,
    kVmcsFieldHostRip, kVmcsFieldPinControls, kVmcsFieldPrimaryControls,
    kVmcsFieldEntryControls, kVmcsFieldExitControls, kVmcsFieldCr0GuestHostMask,
    kVmcsFieldCr4GuestHostMask, kVmcsFieldCr0ReadShadow, kVmcsFieldCr4ReadShadow,
    kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount,
    kVmcsFieldVmentryMsrLoadCount, kVmcsFieldMsrBitmap,
    kVmcsFieldVmentryIntrInfo, kVmcsFieldVmentryExceptionErrorCode,
    kVmcsFieldVmentryInstructionLength, kVmcsFieldTscOffset
};
constexpr u32 kNativeLaunchRootBaseCount = sizeof(kNativeLaunchRootBaseFields) / sizeof(u32);
constexpr u32 kNativeLaunchRootMaximumCount = kNativeLaunchRootBaseCount + 6;
static_assert(kNativeLaunchRootMaximumCount <= kNativeLaunchRootCapacity);

inline u32 BuildNativeLaunchRootFieldList(u32 primary, u32 secondary, bool cet,
                                         NativeLaunchField (&out)[kNativeLaunchRootCapacity]) {
    u32 count = 0;
    for (const auto field : kNativeLaunchRootBaseFields) out[count++].field = field;
    if ((primary & (1U << 31)) != 0) {
        out[count++].field = kVmcsFieldSecondaryControls;
        if ((secondary & (1U << 20)) != 0) out[count++].field = kVmcsFieldXssExitingBitmap;
    }
    if ((primary & (1U << 17)) != 0) out[count++].field = kVmcsFieldTertiaryControls;
    if (cet) {
        out[count++].field = kVmcsFieldHostSCet;
        out[count++].field = kVmcsFieldHostSsp;
        out[count++].field = kVmcsFieldHostInterruptSspTable;
    }
    return count;
}

namespace native_launch_retarget_detail {
using V = NativeLaunchValue;
using Failure = NativeLaunchRetargetFailure;
inline bool Canonical(u64 value, u64 bits) {
    return (bits == 48 || bits == 57) && cet_supervisor_detail::Canonical(value, static_cast<u8>(bits));
}
inline bool Wanted(V value, u32 features) {
    switch (value) {
    case V::Xcr0: return (features & NativeLaunchXsave) != 0;
    case V::Xss: return (features & NativeLaunchXsaves) != 0;
    case V::SCet: return (features & NativeLaunchCet) != 0;
    case V::Pl0: case V::Pl1: case V::Pl2: case V::Ist: case V::Pl3:
        return (features & NativeLaunchUserShadow) != 0;
    case V::UCet: return (features & (NativeLaunchUserShadow | NativeLaunchUserIbt)) != 0;
    case V::Pt: return (features & NativeLaunchPt) != 0;
    case V::Xfd: case V::XfdError: return (features & NativeLaunchXfd) != 0;
    default: return true;
    }
}
template<class Ops, class Read>
bool Sample(Ops& ops, NativeLaunchSnapshot& out, u32 index, Read read) {
    out.failure_index = index;
    if (!ops.Identity()) { out.failure = Failure::Identity; return false; }
    if (!read()) { out.failure = Failure::Capture; return false; }
    if (!ops.Identity()) { out.failure = Failure::Identity; return false; }
    return true;
}
inline bool SegmentValid(const NativeLaunchSegment& s, u32 index) {
    if ((s.ar & ~0x1F0FFU) != 0 || (s.selector & 4U) != 0) return false;
    if (s.selector == 0)
        return index != 1 && index != 7 && s.ar == 0x10000 && s.limit == 0;
    if (((s.descriptor[0] >> 40) & 0xF0FFU) != s.ar) return false;
    u32 limit = static_cast<u32>((s.descriptor[0] & 0xFFFFU) | ((s.descriptor[0] >> 32) & 0xF0000U));
    if ((s.descriptor[0] & (1ULL << 55)) != 0) limit = (limit << 12) | 0xFFFU;
    if (limit != s.limit) return false;
    if (index == 6 || (s.ar & 0x10080U) != 0x80U) return false;
    const u32 type = s.ar & 15U, dpl = (s.ar >> 5) & 3U;
    if (index == 7) return (s.selector & 7U) == 0 && (s.ar & 0x9FU) == 0x8BU;
    if ((s.ar & 0x10U) == 0 || (type & 1U) == 0) return false;
    if (index == 1) return (s.selector & 3U) == 0 && dpl == 0 &&
        (type & 8U) != 0 && (s.ar & 0x6000U) == 0x2000U;
    if (index == 2) return (s.selector & 3U) == 0 && dpl == 0 && (type & 0xAU) == 2;
    return ((type & 8U) == 0 || (type & 2U) != 0) &&
        (type > 0xBU || dpl >= (s.selector & 3U));
}
inline bool StateValid(const NativeLaunchSnapshot& s) {
    const u64 bits = s.Get(V::LinearBits), physical = s.Get(V::PhysicalBits);
    if (!s.ready || (s.features & ~511U) != 0 || (bits != 48 && bits != 57) ||
        (s.cpu_linear_bits != 48 && s.cpu_linear_bits != 57) || physical < 32 || physical > 52 ||
        s.Get(V::Owner) == 0 || s.Get(V::Vmcs) == 0 || (s.Get(V::Vmcs) & 0xFFFU) != 0 ||
        s.Get(V::Cpu) >= 64 || s.root_count == 0 || s.root_count > kNativeLaunchRootCapacity ||
        s.Get(V::IdtLimit) > 0xFFF || ((s.Get(V::IdtLimit) + 1) & 15U) != 0 ||
        s.idt_words != (s.Get(V::IdtLimit) + 1) / 8 || s.idt_words > kNativeLaunchIdtWords ||
        s.Get(V::GdtLimit) > 0xFFFF || !Canonical(s.Get(V::GdtBase), bits) || !Canonical(s.Get(V::IdtBase), bits)) return false;
    const u64 cr0 = s.Get(V::Cr0), cr4 = s.Get(V::Cr4);
    if (((s.features & NativeLaunchXsaves) != 0 && (s.features & NativeLaunchXsave) == 0) ||
        ((s.features & (NativeLaunchCetSImage | NativeLaunchCetUImage)) != 0 && (s.features & NativeLaunchXsaves) == 0) ||
        ((s.features & (NativeLaunchUserShadow | NativeLaunchUserIbt)) != 0 && (s.features & NativeLaunchCet) == 0) ||
        (((s.features & NativeLaunchXsave) != 0) != ((cr4 & (1U << 18)) != 0)) ||
        ((s.features & NativeLaunchXsave) != 0 && !xstate_transition_detail::ValidDependencies(s.Get(V::Xcr0)))) return false;
    for (u32 i = 0; i < 8; ++i) {
        const u64 type = (s.Get(V::Pat) >> (i * 8)) & 0xFFU;
        if (type > 7 || type == 2 || type == 3) return false;
    }
    constexpr u64 unsupported = (1ULL << 12) | (1ULL << 24) | (1ULL << 27) | (1ULL << 28) | (1ULL << 32);
    if ((cr0 & 0x80000001ULL) != 0x80000001ULL || (cr0 & ((3ULL << 29) | 12U)) != 0 ||
        ((cr4 & (1U << 23)) != 0 && (cr0 & (1U << 16)) == 0) ||
        (cr4 & ((1U << 5) | (1U << 13))) != ((1U << 5) | (1U << 13)) || (cr4 & unsupported) != 0 ||
        (s.Get(V::Efer) & ~0xD01ULL) != 0 || (s.Get(V::Efer) & 0xD00U) != 0xD00U) return false;
    const u64 physical_mask = ((1ULL << physical) - 1) & ~0xFFFULL;
    const u64 low = (cr4 & (1U << 17)) != 0 ? 0xFFFULL : 0x18ULL;
    const u64 cr3 = s.Get(V::Cr3);
    if ((cr3 & ~(physical_mask | low)) != 0 || (cr3 & physical_mask) == 0 ||
        !Canonical(s.Get(V::FsBase), bits) || !Canonical(s.Get(V::GsBase), bits) ||
        !Canonical(s.Get(V::KernelGs), bits) || s.segments[4].base != s.Get(V::FsBase) ||
        s.segments[5].base != s.Get(V::GsBase) || s.Get(V::SysenterCs) > 0xFFFF ||
        !Canonical(s.Get(V::SysenterEsp), bits) || !Canonical(s.Get(V::SysenterEip), bits) ||
        s.Get(V::Dr7) > 0xFFFFFFFFULL || (s.Get(V::Dr7) & 0xD800U) != 0 ||
        (s.Get(V::Dr7) & 0x400U) == 0 || (s.Get(V::Debugctl) & ~s.debugctl_mask) != 0 ||
        (s.Get(V::Pt) & 1U) != 0 || s.Get(V::Xfd) != 0 || s.Get(V::XfdError) != 0) return false;
    for (u32 i = 0; i < 8; ++i) {
        if (!SegmentValid(s.segments[i], i) || !Canonical(s.segments[i].base, bits)) return false;
        const auto offset = static_cast<u32>(s.segments[i].selector & 0xFFF8U);
        if (offset != 0 && (offset > s.Get(V::GdtLimit) || s.Get(V::GdtLimit) - offset < (i == 7 ? 15U : 7U))) return false;
    }
    for (u32 i = 0; i < s.root_count; ++i) {
        const auto field = s.root[i].field; const auto value = s.root[i].value;
        if ((field == kVmcsFieldExitMsrStoreCount || field == kVmcsFieldExitMsrLoadCount ||
             field == kVmcsFieldVmentryMsrLoadCount || field == kVmcsFieldVmentryIntrInfo ||
             field == kVmcsFieldHostSCet || field == kVmcsFieldHostSsp ||
             field == kVmcsFieldHostInterruptSspTable) && value != 0) return false;
        if ((field == kVmcsFieldEntryControls && (value & (1U << 20)) != 0) ||
            (field == kVmcsFieldExitControls && (value & (1U << 28)) != 0)) return false;
        for (u32 j = 0; j < i; ++j) if (field == s.root[j].field) return false;
    }
    const CetUserContract user{s.cpu_linear_bits, (s.features & NativeLaunchUserShadow) != 0,
        (s.features & NativeLaunchUserIbt) != 0, (s.features & NativeLaunchCetUImage) != 0};
    return IsCetUserStateSafe({s.Get(V::UCet), s.Get(V::Pl3)}, user) &&
        IsInactiveSupervisorCetStateSafe({s.Get(V::SCet), s.Get(V::Pl0), s.Get(V::Pl1), s.Get(V::Pl2), s.Get(V::Ist)},
            static_cast<u8>(bits), static_cast<u8>(s.cpu_linear_bits), (s.features & NativeLaunchCetSImage) != 0);
}
inline bool SameRoot(const NativeLaunchSnapshot& p, const NativeLaunchSnapshot& c) {
    constexpr V immutable[] = {V::Owner,V::Vmcs,V::Cpu,V::LinearBits,V::PhysicalBits,V::Cr0,V::Cr4,
        V::Efer,V::Pat,V::FsBase,V::GsBase,V::Xcr0,V::Xss,V::SysenterCs,V::SysenterEsp,V::SysenterEip,
        V::GdtBase,V::GdtLimit,V::IdtBase,V::IdtLimit};
    if (p.features != c.features || p.cpu_linear_bits != c.cpu_linear_bits || p.debugctl_mask != c.debugctl_mask ||
        p.root_count != c.root_count || p.idt_words != c.idt_words) return false;
    for (const auto value : immutable) if (p.Get(value) != c.Get(value)) return false;
    for (u32 i = 0; i < p.root_count; ++i)
        if (p.root[i].field != c.root[i].field || p.root[i].value != c.root[i].value) return false;
    for (u32 i = 0; i < p.idt_words; ++i) if (p.idt[i] != c.idt[i]) return false;
    for (u32 i = 0; i < 7; ++i) if (p.tss_ist[i] != c.tss_ist[i]) return false;
    for (u32 i = 0; i < 8; ++i)
        for (u32 j = 0; j < 2; ++j) {
            if (p.segments[i].descriptor[j] != c.prepared_descriptors[i][j]) return false;
            if (p.segments[i].selector == c.segments[i].selector && p.segments[i].descriptor[j] != c.segments[i].descriptor[j]) return false;
        }
    for (u32 i = 1; i < 8; i += 6) {
        const auto& a = p.segments[i]; const auto& b = c.segments[i];
        if (a.selector != b.selector || a.base != b.base || a.limit != b.limit || a.ar != b.ar) return false;
    }
    return true;
}
inline bool Add(NativeLaunchRetargetPlan& p, u32 field, u64 value) {
    if (p.count == kNativeLaunchPlanCapacity) { p.failure = Failure::PlanCapacity; return false; }
    p.fields[p.count].field = field; p.fields[p.count++].value = value;
    return true;
}
}  // namespace native_launch_retarget_detail

template<class Ops>
bool CaptureNativeLaunchRootFields(Ops& ops, NativeLaunchSnapshot& out, bool cet) {
    using namespace native_launch_retarget_detail;
    out.root_count = 0;
    u64 primary = 0, secondary = 0;
    if (!Sample(ops, out, kVmcsFieldPrimaryControls, [&]() {
            return ops.ReadRootField(kVmcsFieldPrimaryControls, primary); })) return false;
    if (primary > 0xFFFFFFFFULL) { out.failure = Failure::InvalidState; return false; }
    if ((primary & (1U << 31)) != 0 &&
        !Sample(ops, out, kVmcsFieldSecondaryControls, [&]() {
            return ops.ReadRootField(kVmcsFieldSecondaryControls, secondary); })) return false;
    if (secondary > 0xFFFFFFFFULL) { out.failure = Failure::InvalidState; return false; }
    out.root_count = BuildNativeLaunchRootFieldList(static_cast<u32>(primary), static_cast<u32>(secondary), cet, out.root);
    for (u32 i = 0; i < out.root_count; ++i) {
        const auto field = out.root[i].field;
        if (!Sample(ops, out, field, [&]() { return ops.ReadRootField(field, out.root[i].value); })) return false;
        if ((field == kVmcsFieldPrimaryControls && out.root[i].value != primary) ||
            (field == kVmcsFieldSecondaryControls && out.root[i].value != secondary)) {
            out.failure = Failure::StaleRoot; return false;
        }
    }
    return true;
}

template<class Ops>
bool CaptureNativeLaunchSnapshot(Ops& ops, NativeLaunchSnapshot& out, const NativeLaunchSnapshot* prepared = nullptr) {
    using namespace native_launch_retarget_detail;
    out.ready = false; out.failure = Failure::None; out.failure_index = 0;
    out.features = ops.Features(); out.debugctl_mask = ops.DebugctlMask(); out.cpu_linear_bits = ops.CpuLinearBits();
    for (u32 i = 0; i < static_cast<u32>(V::Count); ++i) {
        const auto value = static_cast<V>(i); out.values[i] = 0;
        if (Wanted(value, out.features) && !Sample(ops, out, i, [&]() { return ops.ReadValue(value, out.values[i]); })) return false;
    }
    if (out.Get(V::GdtLimit) > 0xFFFF || out.Get(V::IdtLimit) > 0xFFF ||
        ((out.Get(V::IdtLimit) + 1) & 15U) != 0) { out.failure = Failure::InvalidState; return false; }
    for (u32 i = 0; i < 8; ++i) {
        if (!Sample(ops, out, i, [&]() { return ops.ReadSegment(i, out.segments[i]); })) return false;
        if (prepared != nullptr) {
            if (!Sample(ops, out, i, [&]() { return ops.ReadDescriptor(prepared->segments[i].selector, out.prepared_descriptors[i]); })) return false;
        } else for (u32 j = 0; j < 2; ++j) out.prepared_descriptors[i][j] = out.segments[i].descriptor[j];
    }
    out.idt_words = static_cast<u32>((out.Get(V::IdtLimit) + 1) / 8);
    for (u32 i = 0; i < out.idt_words; ++i)
        if (!Sample(ops, out, i, [&]() { return ops.ReadIdtWord(i, out.idt[i]); })) return false;
    for (u32 i = 0; i < 7; ++i)
        if (!Sample(ops, out, i, [&]() { return ops.ReadIst(i, out.tss_ist[i]); })) return false;
    if (!CaptureNativeLaunchRootFields(ops, out, (out.Get(V::Cr4) & (1U << 23)) != 0)) return false;
    out.ready = true;
    if (!StateValid(out)) { out.ready = false; out.failure = Failure::InvalidState; return false; }
    return true;
}

inline bool BuildNativeLaunchRetargetPlan(const NativeLaunchSnapshot& p, const NativeLaunchSnapshot& c,
    u64 frame, u64 thunk, u64 flags, NativeLaunchRetargetPlan& out) {
    using namespace native_launch_retarget_detail;
    out.ready = false; out.count = 0; out.verified = 0; out.failure_index = 0;
    out.failure = Failure::InvalidState; out.frame = frame; out.thunk = thunk; out.flags = flags;
    if (!StateValid(p) || !StateValid(c) || frame < 0x10000 || (frame & 15U) != 0 ||
        !Canonical(frame, c.Get(V::LinearBits)) || !Canonical(thunk, c.Get(V::LinearBits)) || thunk < 0x10000 ||
        (flags & 2U) == 0 || (flags & ~0x3F7FD7ULL) != 0 || (flags & ((1U << 17) | (3U << 19))) != 0) return false;
    out.failure = Failure::StaleRoot;
    if (!SameRoot(p, c)) return false;
    out.failure = Failure::None;
    const auto put = [&](u32 field, u64 value) { return Add(out, field, value); };
    for (u32 i = 0; i < 8; ++i) {
        const auto& segment = c.segments[i];
        if (!put(kVmcsFieldGuestEsSelector + i * 2, segment.selector) ||
            !put(kVmcsFieldGuestEsLimit + i * 2, segment.limit) ||
            !put(kVmcsFieldGuestEsArBytes + i * 2, segment.ar) ||
            !put(kVmcsFieldGuestEsBase + i * 2, segment.base)) return false;
        if (i < 6 && !put(kVmcsFieldHostEsSelector + i * 2, segment.selector & 0xFFF8U)) return false;
    }
    if (!put(kVmcsFieldGuestCr0, c.Get(V::Cr0)) || !put(kVmcsFieldGuestCr3, c.Get(V::Cr3)) ||
        !put(kVmcsFieldGuestCr4, c.Get(V::Cr4)) || !put(kVmcsFieldGuestRip, thunk) ||
        !put(kVmcsFieldGuestRsp, frame) || !put(kVmcsFieldGuestRflags, flags) ||
        !put(kVmcsFieldGuestDr7, c.Get(V::Dr7)) || !put(kVmcsFieldGuestDebugctl, c.Get(V::Debugctl)) ||
        !put(kVmcsFieldGuestEfer, c.Get(V::Efer)) || !put(kVmcsFieldGuestPat, c.Get(V::Pat)) ||
        !put(kVmcsFieldGuestGdtrBase, c.Get(V::GdtBase)) || !put(kVmcsFieldGuestGdtrLimit, c.Get(V::GdtLimit)) ||
        !put(kVmcsFieldGuestIdtrBase, c.Get(V::IdtBase)) || !put(kVmcsFieldGuestIdtrLimit, c.Get(V::IdtLimit)) ||
        !put(kVmcsFieldGuestSysenterCs, c.Get(V::SysenterCs)) || !put(kVmcsFieldGuestSysenterEsp, c.Get(V::SysenterEsp)) ||
        !put(kVmcsFieldGuestSysenterEip, c.Get(V::SysenterEip)) || !put(kVmcsFieldGuestInterruptibilityInfo, 0) ||
        !put(kVmcsFieldGuestActivityState, 0) || !put(kVmcsFieldGuestPendingDebugExceptions, 0)) return false;
    if ((c.Get(V::Cr4) & (1U << 23)) != 0 &&
        (!put(kVmcsFieldGuestSCet, c.Get(V::SCet)) || !put(kVmcsFieldGuestSsp, 0) ||
         !put(kVmcsFieldGuestInterruptSspTable, c.Get(V::Ist)))) return false;
    return true;
}
template<class Ops>
bool CommitNativeLaunchRetarget(Ops& ops, const NativeLaunchSnapshot& p, const NativeLaunchSnapshot& c,
    u64 frame, u64 thunk, u64 flags, NativeLaunchRetargetPlan& out) {
    using namespace native_launch_retarget_detail;
    if (!BuildNativeLaunchRetargetPlan(p, c, frame, thunk, flags, out)) return false;
    const auto identity = [&]() {
        if (ops.Identity()) return true;
        out.failure = Failure::Identity; return false;
    };
    for (u32 i = 0; i < out.count; ++i) {
        out.failure_index = i; u64 actual = 0;
        if (!identity()) return false;
        if (!ops.Write(out.fields[i].field, out.fields[i].value)) { out.failure = Failure::Write; return false; }
        if (!identity()) return false;
        if (!ops.Read(out.fields[i].field, actual) || actual != out.fields[i].value) { out.failure = Failure::Readback; return false; }
        if (!identity()) return false;
        ++out.verified;
    }
    if (!identity()) return false;
    if (!ops.Publish(c, out)) { out.failure = Failure::Commit; return false; }
    if (!identity()) return false;
    out.ready = true;
    return true;
}
}  // namespace knhv
