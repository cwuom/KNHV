#pragma once

#include "knhv_native_cet_bootstrap.h"

namespace knhv {
enum class NativeSspProgramStatus { Ready, Deferred, Failed };

namespace native_ssp_program_detail {
constexpr u32 kFields[] = {kVmcsFieldPinControls, kVmcsFieldPrimaryControls,
    kVmcsFieldEntryControls, kVmcsFieldExitControls, kVmcsFieldGuestCr0, kVmcsFieldGuestCr3,
    kVmcsFieldGuestCr4, kVmcsFieldGuestRip, kVmcsFieldGuestRsp, kVmcsFieldGuestRflags,
    kVmcsFieldGuestDr7, kVmcsFieldGuestDebugctl, kVmcsFieldGuestEfer, kVmcsFieldGuestPat,
    kVmcsFieldGuestSCet, kVmcsFieldGuestSsp, kVmcsFieldGuestInterruptSspTable,
    kVmcsFieldVmentryIntrInfo, kVmcsFieldVmentryExceptionErrorCode, kVmcsFieldVmentryInstructionLength,
    kVmcsFieldGuestInterruptibilityInfo, kVmcsFieldGuestActivityState, kVmcsFieldGuestPendingDebugExceptions,
    kVmcsFieldHostRip, kVmcsFieldHostRsp, kVmcsFieldExceptionBitmap,
    kVmcsFieldPageFaultErrorCodeMask, kVmcsFieldPageFaultErrorCodeMatch};
constexpr u32 kCount = sizeof(kFields) / sizeof(kFields[0]);
constexpr u64 kMask = (1ULL << kCount) - 1;
static_assert(kCount == 28 && kCount <= kNativeSspBridgeFieldCapacity);

inline bool Canonical(u64 value, u64 bits) {
    if (bits != 48 && bits != 57) return false;
    const u64 upper = value >> (bits - 1);
    return upper == 0 || upper == (~u64{0} >> (bits - 1));
}
template <class Ops>
NativeSspProgramStatus Boundary(Ops& ops, const NativeSspBridgeControl& control) {
    if (!ops.Identity()) return NativeSspProgramStatus::Failed;
    return control.Cancel() == 0 ? NativeSspProgramStatus::Ready : NativeSspProgramStatus::Deferred;
}
template <class Ops>
NativeSspProgramStatus Capture(Ops& ops, NativeSspBridgeControl& control) {
    using Status = NativeSspProgramStatus;
    control.field_count = kCount;
    for (u32 i = 0; i < kCount; ++i) {
        const auto before = Boundary(ops, control);
        if (before != Status::Ready) return before;
        u64 value = 0;
        const bool read = ops.Read(kFields[i], value);
        if (read) {
            control.original[i] = {kFields[i], value};
            control.captured |= 1ULL << i;
        }
        const auto after = Boundary(ops, control);
        if (!read) return Status::Failed;
        if (after != Status::Ready) return after;
    }
    return Status::Ready;
}
template <class Ops>
NativeSspProgramStatus ReadHost(Ops& ops, const NativeSspBridgeControl& control, u64 (&values)[5]) {
    using Status = NativeSspProgramStatus;
    constexpr u32 fields[] = {kVmcsFieldHostCr0, kVmcsFieldHostCr3, kVmcsFieldHostCr4,
        kVmcsFieldHostEfer, kVmcsFieldHostPat};
    for (u32 i = 0; i < 5; ++i) {
        const auto before = Boundary(ops, control);
        if (before != Status::Ready) return before;
        const bool read = ops.Read(fields[i], values[i]);
        const auto after = Boundary(ops, control);
        if (!read) return Status::Failed;
        if (after != Status::Ready) return after;
    }
    return Status::Ready;
}
template <class Ops>
NativeSspProgramStatus Program(Ops& ops, NativeSspBridgeControl& control, const u64 (&values)[kCount]) {
    using Status = NativeSspProgramStatus;
    for (u32 i = 0; i < kCount; ++i) {
        const auto before = Boundary(ops, control);
        if (before != Status::Ready) return before;
        const bool allowed = ops.Allows(kFields[i], values[i]);
        const auto after = Boundary(ops, control);
        if (!allowed) return Status::Failed;
        if (after != Status::Ready) return after;
    }
    for (u32 i = 0; i < kCount; ++i) {
        const auto before = Boundary(ops, control);
        if (before != Status::Ready) return before;
        // an unsuccessful hardware write can still require restoration
        control.modified |= 1ULL << i;
        const bool written = ops.Write(kFields[i], values[i]);
        auto after = Boundary(ops, control);
        if (!written) return Status::Failed;
        if (after != Status::Ready) return after;
        const auto before_read = Boundary(ops, control);
        if (before_read != Status::Ready) return before_read;
        u64 actual = 0;
        const bool read = ops.Read(kFields[i], actual);
        if (read && actual == values[i]) control.verified |= 1ULL << i;
        after = Boundary(ops, control);
        if (!read || actual != values[i]) return Status::Failed;
        if (after != Status::Ready) return after;
    }
    return Status::Ready;
}
inline bool RestoreMetadata(const NativeSspBridgeControl& control) {
    if ((control.captured | control.modified | control.verified | control.restored) & ~kMask) return false;
    if ((control.modified & ~control.captured) != 0 || (control.verified & ~control.modified) != 0 ||
        (control.restored & ~control.captured) != 0) return false;
    if (control.field_count == 0)
        return (control.captured | control.modified | control.verified | control.restored) == 0;
    if (control.field_count != kCount) return false;
    for (u32 i = 0; i < kCount; ++i)
        if ((control.captured & (1ULL << i)) != 0 && control.original[i].field != kFields[i]) return false;
    return true;
}
}  // namespace native_ssp_program_detail

template <class Ops>
NativeSspProgramStatus PrepareNativeSspProgram(Ops& ops, NativeSspBridgeControl& control, u64 host_rip) {
    using namespace native_ssp_program_detail;
    using Status = NativeSspProgramStatus;
    const auto boundary = Boundary(ops, control);
    if (boundary != Status::Ready) return boundary;
    if (control.Phase() != NativeSspBridgePhase::Preparing || control.field_count != 0 || control.status != 0 ||
        (control.captured | control.modified | control.verified | control.restored) != 0) return Status::Failed;
    const auto captured = Capture(ops, control);
    if (captured != Status::Ready) return captured;
    const auto pin = control.original[0].value;
    if ((pin & ~0x16ULL) != 0x28 || !Canonical(control.guest_rip, control.linear_bits) ||
        !Canonical(host_rip, control.linear_bits) || !Canonical(control.guest_rsp, control.linear_bits) ||
        (control.guest_rsp & 15U) != 0 || control.guest_rsp != control.commit_rsp ||
        control.guest_rsp != control.exit_rsp ||
        !IsNativeGuestSspValid(control.desired_ssp, static_cast<u32>(control.linear_bits))) return Status::Failed;
    u64 host[5]{};
    const auto read = ReadHost(ops, control, host);
    if (read != Status::Ready) return read;
    const u64 values[kCount] = {pin & ~(1ULL << 5), control.original[1].value & ~(1ULL << 22),
        control.original[2].value | (1ULL << 20), control.original[3].value & ~(1ULL << 28),
        host[0], host[1], host[2] & ~(1ULL << 23), control.guest_rip, control.guest_rsp, 2, 0x400, 0,
        host[3], host[4], 0, control.desired_ssp, 0, 0, 0, 0, 8, 0, 0,
        host_rip, control.exit_rsp, 0xFFFFFFFF, 0, 0};
    const auto programmed = Program(ops, control, values);
    if (programmed != Status::Ready) return programmed;
    const auto final = Boundary(ops, control);
    if (final != Status::Ready) return final;
    control.status = 1;
    return Status::Ready;
}

template <class Ops>
bool RestoreNativeSspProgram(Ops& ops, NativeSspBridgeControl& control) {
    using namespace native_ssp_program_detail;
    if (control.Phase() != NativeSspBridgePhase::Cancelling || !RestoreMetadata(control) || !ops.Identity()) return false;
    for (u32 i = 0; i < kCount; ++i) {
        if ((control.modified & (1ULL << i)) == 0) continue;
        if (!ops.Identity()) return false;
        const bool written = ops.Write(kFields[i], control.original[i].value);
        const bool identity = ops.Identity();
        if (!written || !identity) return false;
    }
    for (u32 i = 0; i < kCount; ++i) {
        if ((control.captured & (1ULL << i)) == 0) continue;
        u64 actual = 0;
        if (!ops.Identity()) return false;
        const bool read = ops.Read(kFields[i], actual);
        if (read && actual == control.original[i].value) control.restored |= 1ULL << i;
        const bool identity = ops.Identity();
        if (!read || actual != control.original[i].value || !identity) return false;
    }
    return ops.Identity();
}
}  // namespace knhv
