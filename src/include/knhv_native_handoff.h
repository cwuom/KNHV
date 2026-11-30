#pragma once

#include <cstddef>
#include "knhv_nested.h"
#include "knhv_vmx_arch.h"
#include "knhv_vmx_capability.h"

namespace knhv {
constexpr u64 kNativeHandoffSignature = 0x31303030464F484EULL;
enum class NativeHandoffPhase : u32 { Idle, Armed, Bound, Sealed, Off, Restored, Returned, Failed };

struct NativeHandoffBinding {
    u64 owner = 0, frame = 0, vmcs01 = 0, sequence = 0, attempt = 0;
    u32 cpu = 0;
};

struct NativeHandoffState {
    u64 signature = 0, attempt = 0, owner = 0, frame = 0, vmcs01 = 0, sequence = 0;
    u64 raw_cr4 = 0, mask = 0, shadow = 0, target_cr4 = 0;
    u64 completed_attempt = 0, vmxoff_flags = 0, applied_cr4 = 0;
    u32 cpu = 0;
    NativeHandoffPhase phase = NativeHandoffPhase::Idle;
};
static_assert(offsetof(NativeHandoffState, signature) == 0x00);
static_assert(offsetof(NativeHandoffState, attempt) == 0x08);
static_assert(offsetof(NativeHandoffState, owner) == 0x10);
static_assert(offsetof(NativeHandoffState, frame) == 0x18);
static_assert(offsetof(NativeHandoffState, vmcs01) == 0x20);
static_assert(offsetof(NativeHandoffState, sequence) == 0x28);
static_assert(offsetof(NativeHandoffState, raw_cr4) == 0x30);
static_assert(offsetof(NativeHandoffState, mask) == 0x38);
static_assert(offsetof(NativeHandoffState, shadow) == 0x40);
static_assert(offsetof(NativeHandoffState, target_cr4) == 0x48);
static_assert(offsetof(NativeHandoffState, completed_attempt) == 0x50);
static_assert(offsetof(NativeHandoffState, vmxoff_flags) == 0x58);
static_assert(offsetof(NativeHandoffState, applied_cr4) == 0x60);
static_assert(offsetof(NativeHandoffState, cpu) == 0x68);
static_assert(offsetof(NativeHandoffState, phase) == 0x6C);
static_assert(sizeof(NativeHandoffState) == 0x70);

inline bool IsNativeHandoffBindingValid(const NativeHandoffBinding& id) {
    return id.owner != 0 && (id.owner & 7U) == 0 && id.frame != 0 && (id.frame & 63U) == 0 &&
        id.vmcs01 != 0 && (id.vmcs01 & 0xFFFU) == 0 && id.cpu < kVmxCapabilityMaxProcessors && id.attempt != 0;
}
inline bool IsNativeHandoffAttemptOwner(const NativeHandoffState& state, const NativeHandoffBinding& id) {
    return IsNativeHandoffBindingValid(id) && state.signature == kNativeHandoffSignature &&
        state.attempt == id.attempt && state.owner == id.owner && state.frame == id.frame &&
        state.vmcs01 == id.vmcs01 && state.cpu == id.cpu;
}
inline bool IsNativeHandoffOwner(const NativeHandoffState& state, const NativeHandoffBinding& id) {
    return IsNativeHandoffAttemptOwner(state, id) && state.sequence == id.sequence;
}
inline bool BeginNativeHandoff(NativeHandoffState& state, NativeHandoffBinding& id) {
    bool virgin = true;
    const auto* bytes = reinterpret_cast<const unsigned char*>(&state);
    for (std::size_t index = 0; index < sizeof(state); ++index) virgin = virgin && bytes[index] == 0;
    const bool idle = state.signature == kNativeHandoffSignature && state.phase == NativeHandoffPhase::Idle &&
        state.completed_attempt == 0 && state.vmxoff_flags == 0;
    const u64 previous = state.attempt;
    id.attempt = 0;
    id.sequence = 0;
    if ((!virgin && !idle) || previous == ~u64{0}) return false;
    state = {};
    state.signature = kNativeHandoffSignature;
    state.attempt = previous + 1;
    id.attempt = state.attempt;
    if (!IsNativeHandoffBindingValid(id)) { state.phase = NativeHandoffPhase::Failed; return false; }
    state.owner = id.owner; state.frame = id.frame; state.vmcs01 = id.vmcs01;
    state.sequence = id.sequence; state.cpu = id.cpu; state.phase = NativeHandoffPhase::Armed;
    return true;
}
inline bool BindNativeHandoffRoot(NativeHandoffState& state, const NativeHandoffBinding& id) {
    if (!IsNativeHandoffAttemptOwner(state, id) || state.phase != NativeHandoffPhase::Armed ||
        state.sequence != 0 || state.completed_attempt != 0 || state.vmxoff_flags != 0) return false;
    state.sequence = id.sequence;
    state.phase = NativeHandoffPhase::Bound;
    return true;
}
inline bool CancelNativeHandoff(NativeHandoffState& state, const NativeHandoffBinding& id) {
    const bool armed = state.phase == NativeHandoffPhase::Armed && IsNativeHandoffAttemptOwner(state, id);
    const bool bound = state.phase == NativeHandoffPhase::Bound && IsNativeHandoffOwner(state, id);
    if ((!armed && !bound) ||
        state.completed_attempt != 0 || state.vmxoff_flags != 0) return false;
    state = {};
    state.signature = kNativeHandoffSignature;
    state.attempt = id.attempt;
    return true;
}
inline bool IsNativeCr4HandoffValid(const NativeHandoffState& state) {
    return (state.raw_cr4 & kCr4Vmxe) != 0 && state.mask == kCr4Vmxe &&
        state.target_cr4 == ResolveVirtualCr4(state.raw_cr4, state.mask, state.shadow);
}
namespace native_handoff_detail {
inline bool CanDeferSealed(const NativeHandoffState& state, const NativeHandoffBinding& id) {
    return IsNativeHandoffOwner(state, id) && state.phase == NativeHandoffPhase::Sealed &&
        IsNativeCr4HandoffValid(state) && state.completed_attempt == 0 &&
        state.vmxoff_flags == 0 && state.applied_cr4 == 0;
}
inline bool UnsealForDeferral(NativeHandoffState& state, const NativeHandoffBinding& id) {
    if (!CanDeferSealed(state, id)) return false;
    state.raw_cr4 = 0; state.mask = 0; state.shadow = 0; state.target_cr4 = 0;
    state.applied_cr4 = 0;
    state.phase = NativeHandoffPhase::Bound;
    return true;
}
}  // namespace native_handoff_detail
inline bool SealNativeHandoff(NativeHandoffState& state, const NativeHandoffBinding& id,
    u64 raw, u64 mask, u64 shadow, u64 expected_raw) {
    const bool owned = IsNativeHandoffOwner(state, id);
    const bool ready = owned && state.phase == NativeHandoffPhase::Bound &&
        state.completed_attempt == 0 && state.vmxoff_flags == 0;
    if (owned) state.phase = NativeHandoffPhase::Failed;
    if (!ready || raw != expected_raw || (raw & kCr4Vmxe) == 0 || mask != kCr4Vmxe) return false;
    state.raw_cr4 = raw; state.mask = mask; state.shadow = shadow;
    state.target_cr4 = ResolveVirtualCr4(raw, mask, shadow);
    state.phase = NativeHandoffPhase::Sealed;
    return true;
}
template <typename Ops>
bool CaptureNativeHandoff(Ops& ops, NativeHandoffState& state, const NativeHandoffBinding& id, u64 expected_raw) {
    u64 current = 0, raw = 0, mask = 0, shadow = 0;
    if (!IsNativeHandoffOwner(state, id) || state.phase != NativeHandoffPhase::Bound ||
        !ops.Identity(true, false) || !ops.ReadCurrent(current) || current != id.vmcs01 ||
        !ops.ReadField(kVmcsFieldGuestCr4, raw) || !ops.ReadField(kVmcsFieldCr4GuestHostMask, mask) ||
        !ops.ReadField(kVmcsFieldCr4ReadShadow, shadow) ||
        !ops.Identity(true, false)) {
        state.phase = NativeHandoffPhase::Failed;
        return false;
    }
    return SealNativeHandoff(state, id, raw, mask, shadow, expected_raw);
}
inline bool HasNativeVmxoffReceipt(const NativeHandoffState& state, const NativeHandoffBinding& id) {
    return IsNativeHandoffOwner(state, id) && IsNativeCr4HandoffValid(state) &&
        state.completed_attempt == id.attempt && (state.vmxoff_flags & 0x41U) == 0;
}
inline bool IsNativeHandoffOff(const NativeHandoffState& state, const NativeHandoffBinding& id, u64 actual_cr4) {
    return state.phase == NativeHandoffPhase::Off && HasNativeVmxoffReceipt(state, id) && actual_cr4 == state.target_cr4;
}
inline bool IsNativeHandoffRestored(const NativeHandoffState& state, const NativeHandoffBinding& id) {
    return state.phase == NativeHandoffPhase::Restored && HasNativeVmxoffReceipt(state, id) &&
        state.applied_cr4 == state.target_cr4;
}
inline bool ConfirmNativeHandoffReturn(NativeHandoffState& state, const NativeHandoffBinding& id) {
    if (!IsNativeHandoffRestored(state, id)) return false;
    state.phase = NativeHandoffPhase::Returned;
    return true;
}
inline bool IsNativeHandoffReturned(const NativeHandoffState& state, const NativeHandoffBinding& id) {
    return state.phase == NativeHandoffPhase::Returned && HasNativeVmxoffReceipt(state, id) &&
        state.applied_cr4 == state.target_cr4;
}
}  // namespace knhv
