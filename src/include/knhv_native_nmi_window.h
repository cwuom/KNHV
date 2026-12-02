#pragma once

#include "knhv_native_nmi_delivery.h"

namespace knhv {

constexpr u32 kNativeRootNmiPins = (1U << 3) | (1U << 5);
constexpr u32 kNativeRootNmiWindow = 1U << 22;

inline bool HasNativeRootNmiWindowCapability(u64 pin, u64 primary) {
    return native_nmi_detail::WindowCapability(pin, primary);
}

inline bool BuildNativeRootNmiPins(u64 pin, u64 primary, u32& target) {
    target = 0;
    if (!HasNativeRootNmiWindowCapability(pin, primary)) return false;
    const u32 adjusted = (kNativeRootNmiPins | static_cast<u32>(pin)) & static_cast<u32>(pin >> 32);
    if ((adjusted & kNativeRootNmiPins) != kNativeRootNmiPins || (adjusted & ~0x3EU) != 0) return false;
    target = adjusted;
    return true;
}

inline bool IsNativeRootNmiSource(u64 pin, u64 primary) {
    const auto pair = pin & kNativeRootNmiPins;
    return (pin & ~0x3EULL) == 0 && (pair == 0 || pair == kNativeRootNmiPins) &&
        ((primary & kNativeRootNmiWindow) == 0 || pair == kNativeRootNmiPins);
}

inline bool SealNativeNmiWindowCapabilities(NativeNmiDelivery& state, const NativeNmiBinding& binding,
    u64 pin, u64 primary) {
    u32 target = 0;
    if (!native_nmi_detail::Owner(state, binding) || !BuildNativeRootNmiPins(pin, primary, target)) return false;
    if (state.window_ready == 1) return state.pin_capability == pin && state.primary_capability == primary;
    if (state.phase != NativeNmiDeliveryPhase::Idle || state.armed_attempt != 0 || state.attempts != 0 ||
        state.pin_capability != 0 || state.primary_capability != 0 || state.window_armed != 0) return false;
    state.pin_capability = pin;
    state.primary_capability = primary;
    state.window_ready = 1;
    return true;
}

inline bool IsNativeNmiWindowReady(const NativeNmiDelivery& state) {
    return state.window_ready == 1 && HasNativeRootNmiWindowCapability(state.pin_capability, state.primary_capability);
}

inline bool IsNativeRootAsyncExit(u32 raw_reason) {
    const auto reason = raw_reason & 0xFFFFU;
    return (raw_reason & (1U << 31)) == 0 && (reason == 0 || reason == 8);
}

inline bool IsNativeRootPhysicalNmi(u32 raw_reason, u32 interruption) {
    return (raw_reason & 0x8000FFFFU) == 0 && (interruption & ~0x800017FFU) == 0 &&
        (interruption & 0x800007FFU) == 0x80000202U;
}

inline bool IsNativeRootNmiWindowExit(u32 raw_reason, u64 primary, const NativeNmiDelivery& state) {
    return (raw_reason & 0x8000FFFFU) == 8 && primary <= 0xFFFFFFFFULL &&
        (primary & kNativeRootNmiWindow) != 0 && state.window_armed == 1 && IsNativeNmiWindowReady(state);
}

template <typename Ops>
NativeNmiDeliveryResult PrepareNativeNmiWindow(Ops& ops, NativeNmiDelivery& state, const NativeNmiBinding& binding) {
    using namespace native_nmi_detail;
    const auto result = PrepareNativeNmiDelivery(ops, state, binding);
    if (result == NativeNmiDeliveryResult::Failed || result == NativeNmiDeliveryResult::Incomplete) return result;
    if (!IsNativeNmiWindowReady(state)) return Fail(state);
    if (result != NativeNmiDeliveryResult::Waiting && state.window_armed == 0) return result;
    auto ticket = Freeze(state);
    const auto authorized = [&]() {
        return ops.Identity() && Owner(state, binding) && Match(state, ticket) && IsNativeNmiWindowReady(state);
    };
    u64 pin = 0, primary = 0;
    if (!authorized() || !ops.Read(kVmcsFieldPinControls, pin) || !ops.Read(kVmcsFieldPrimaryControls, primary) ||
        pin > 0xFFFFFFFFULL || primary > 0xFFFFFFFFULL || (pin & kNativeRootNmiPins) != kNativeRootNmiPins ||
        !IsNativeRootNmiSource(pin, primary)) return Fail(state);
    const u64 target = result == NativeNmiDeliveryResult::Waiting ? primary | kNativeRootNmiWindow :
        primary & ~static_cast<u64>(kNativeRootNmiWindow);
    if (!authorized()) return Fail(state);
    if (result == NativeNmiDeliveryResult::Waiting) {
        u64 entry = 0, blocking = 0, moved = 0;
        if (!ops.Read(kVmcsFieldVmentryIntrInfo, entry) || !ops.Read(kVmcsFieldGuestInterruptibilityInfo, blocking) ||
            entry > 0xFFFFFFFFULL || blocking > 0xFFFFFFFFULL) return Fail(state);
        // STI blocking does not hold the NMI window closed on every processor, so the armed window could exit forever
        if ((entry & (1U << 31)) == 0 && (blocking & 3U) == 1U) {
            const u64 shadow = (blocking & ~1ULL) | 2U;
            if (!ops.Write(kVmcsFieldGuestInterruptibilityInfo, shadow) ||
                !ops.Read(kVmcsFieldGuestInterruptibilityInfo, moved) || moved != shadow) return Fail(state);
        }
    }
    if ((target & kNativeRootNmiWindow) != 0) state.window_armed = 1;
    ticket = Freeze(state);
    u64 observed = 0;
    if (target != primary && (!ops.Write(kVmcsFieldPrimaryControls, target) ||
        !ops.Read(kVmcsFieldPrimaryControls, observed) || observed != target)) return Fail(state);
    if (!authorized()) return Fail(state);
    if ((target & kNativeRootNmiWindow) == 0) state.window_armed = 0;
    return result;
}

}  // namespace knhv
