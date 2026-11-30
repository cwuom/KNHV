#pragma once

#include "knhv_native_root_nmi.h"

namespace knhv {

constexpr u64 kNativeNmiDeliverySignature = 0x4B4E48564E4D4944ULL;
constexpr u32 kNativeNmiDeliveryOffset = kNativeRootNmiOffset + sizeof(NativeRootNmiControl);
enum class NativeNmiDeliveryPhase : u32 { Idle, Armed, Retry, Failed };
enum class NativeNmiDeliveryResult : u32 { Idle, Waiting, Armed, Delivered, Retry, Incomplete, Failed };

struct NativeNmiBinding {
    u64 owner = 0, idt_base = 0, vmcs01 = 0, frame = 0;
    u32 cpu = ~u32{0};
    u64 sequence = 0;
};

struct NativeNmiDelivery {
    static void* operator new(std::size_t, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}
    u64 signature = 0;
    u32 size = 0, version = 0;
    u64 owner = 0, idt_base = 0, vmcs01 = 0, frame = 0;
    u32 cpu = ~u32{0};
    NativeNmiDeliveryPhase phase = NativeNmiDeliveryPhase::Idle;
    u64 sequence = 0, event_id = 0, attempts = 0, armed_attempt = 0;
    u64 pin_capability = 0, primary_capability = 0, window_ready = 0;
    u64 window_armed = 0, reserved = 0;
};

static_assert(sizeof(NativeNmiDelivery) == 0x80);
static_assert(kNativeNmiDeliveryOffset == 0x1080);
static_assert(kNativeNmiDeliveryOffset + sizeof(NativeNmiDelivery) <= kNativeHostIdtBytes);
static_assert(offsetof(NativeNmiDelivery, pin_capability) == 0x58);
static_assert(offsetof(NativeNmiDelivery, primary_capability) == 0x60);
static_assert(offsetof(NativeNmiDelivery, window_ready) == 0x68);
static_assert(offsetof(NativeNmiDelivery, window_armed) == 0x70);

namespace native_nmi_detail {
inline bool WindowCapability(u64 pin, u64 primary) {
    const u32 low = static_cast<u32>(pin), high = static_cast<u32>(pin >> 32);
    return (low & ~0x3EU) == 0 && (low & ~high) == 0 && (high & 0x28U) == 0x28U &&
        ((primary >> 32) & (1U << 22)) != 0 && (primary & (1U << 22)) == 0;
}
inline bool ReservedZero(const NativeNmiDelivery& state) {
    return state.reserved == 0;
}
inline bool Virgin(const NativeNmiDelivery& state) {
    return state.signature == 0 && state.size == 0 && state.version == 0 && state.owner == 0 && state.idt_base == 0 &&
        state.vmcs01 == 0 && state.frame == 0 && state.cpu == ~u32{0} && state.phase == NativeNmiDeliveryPhase::Idle &&
        state.sequence == 0 && state.event_id == 0 && state.attempts == 0 && state.armed_attempt == 0 &&
        state.pin_capability == 0 && state.primary_capability == 0 && state.window_ready == 0 &&
        state.window_armed == 0 && ReservedZero(state);
}
inline bool Address(const NativeNmiDelivery& state, const NativeNmiBinding& binding) {
    return binding.owner != 0 && (binding.owner & 7U) == 0 && binding.idt_base != 0 && (binding.idt_base & 7U) == 0 &&
        binding.idt_base <= ~u64{0} - kNativeNmiDeliveryOffset &&
        reinterpret_cast<u64>(&state) == binding.idt_base + kNativeNmiDeliveryOffset &&
        IsNativeVmcsFrame(binding.vmcs01) && binding.frame != 0 && (binding.frame & 63U) == 0 &&
        binding.cpu < kVmxCapabilityMaxProcessors;
}
inline bool Owner(const NativeNmiDelivery& state, const NativeNmiBinding& binding) {
    return Address(state, binding) && state.signature == kNativeNmiDeliverySignature && state.size == sizeof(state) &&
        state.version == 1 && state.owner == binding.owner && state.idt_base == binding.idt_base &&
        state.vmcs01 == binding.vmcs01 && state.frame == binding.frame && state.cpu == binding.cpu && state.window_armed <= 1 &&
        (state.window_ready == 0 ? state.pin_capability == 0 && state.primary_capability == 0 :
            state.window_ready == 1 && WindowCapability(state.pin_capability, state.primary_capability)) && ReservedZero(state);
}
struct Ticket {
    NativeNmiDeliveryPhase phase;
    u64 sequence, event_id, attempts, armed_attempt;
    u64 pin_capability, primary_capability, window_ready, window_armed;
};
inline Ticket Freeze(const NativeNmiDelivery& state) {
    return {state.phase, state.sequence, state.event_id, state.attempts, state.armed_attempt,
        state.pin_capability, state.primary_capability, state.window_ready, state.window_armed};
}
inline bool Match(const NativeNmiDelivery& state, const Ticket& ticket) {
    return state.phase == ticket.phase && state.sequence == ticket.sequence && state.event_id == ticket.event_id &&
        state.attempts == ticket.attempts && state.armed_attempt == ticket.armed_attempt &&
        state.pin_capability == ticket.pin_capability && state.primary_capability == ticket.primary_capability &&
        state.window_ready == ticket.window_ready && state.window_armed == ticket.window_armed;
}
inline NativeNmiDeliveryResult Fail(NativeNmiDelivery& state) {
    state.phase = NativeNmiDeliveryPhase::Failed;
    return NativeNmiDeliveryResult::Failed;
}
}  // namespace native_nmi_detail

inline bool InitializeNativeNmiDelivery(NativeNmiDelivery& state, const NativeNmiBinding& binding) {
    if (!native_nmi_detail::Virgin(state) || !native_nmi_detail::Address(state, binding) || binding.sequence != 0) return false;
    state.size = sizeof(state);
    state.version = 1;
    state.owner = binding.owner;
    state.idt_base = binding.idt_base;
    state.vmcs01 = binding.vmcs01;
    state.frame = binding.frame;
    state.cpu = binding.cpu;
    state.signature = kNativeNmiDeliverySignature;
    return true;
}
inline bool CanReleaseNativeNmiDelivery(const NativeNmiDelivery& state, const NativeNmiBinding& binding) {
    return native_nmi_detail::Virgin(state) || (native_nmi_detail::Owner(state, binding) &&
        state.phase == NativeNmiDeliveryPhase::Idle && state.armed_attempt == 0 && state.window_armed == 0);
}

template <typename Ops>
NativeNmiDeliveryResult PrepareNativeNmiDelivery(Ops& ops, NativeNmiDelivery& state, const NativeNmiBinding& binding) {
    using namespace native_nmi_detail;
    using Phase = NativeNmiDeliveryPhase;
    using Result = NativeNmiDeliveryResult;
    const auto expected = binding;
    if (!Owner(state, expected) || state.phase == Phase::Failed) return Fail(state);
    if (state.phase == Phase::Idle && state.armed_attempt != 0) return Fail(state);
    if (state.phase == Phase::Armed) return Result::Incomplete;
    const bool retry = state.phase == Phase::Retry;
    if (state.phase != Phase::Idle && !retry) return Fail(state);
    if (retry && (state.event_id == 0 || state.armed_attempt == 0 || state.armed_attempt > state.attempts ||
        state.sequence != expected.sequence)) return Fail(state);
    const auto ticket = Freeze(state);
    const u64 pending = ops.Pending();
    if (!Owner(state, expected) || !Match(state, ticket) || pending > 1) return Fail(state);
    if (!retry && pending == 0) return Result::Idle;
    const auto authorized = [&]() { return ops.Identity() && Owner(state, expected) && Match(state, ticket); };
    const auto read = [&](u32 field, u64& value) {
        return ops.Read(field, value) && value <= 0xFFFFFFFFULL && Owner(state, expected) && Match(state, ticket);
    };
    u64 pin = 0, entry = 0, blocking = 0, activity = 0, pending_debug = 0;
    if (!authorized() || !read(kVmcsFieldPinControls, pin) || !read(kVmcsFieldVmentryIntrInfo, entry) ||
        !read(kVmcsFieldGuestInterruptibilityInfo, blocking) || !read(kVmcsFieldGuestActivityState, activity) ||
        !read(kVmcsFieldGuestPendingDebugExceptions, pending_debug)) return Fail(state);
    const bool virtual_nmi = (pin & (1U << 5)) != 0;
    if (((pin & (1U << 3)) != 0) != virtual_nmi || activity > 3) return Fail(state);
    if ((entry & (1U << 31)) != 0 || (blocking & 3U) != 0 || (!retry && (blocking & 8U) != 0) || activity == 3)
        return Result::Waiting;
    // injecting NMI discards pending debug traps, which have higher priority
    if (activity <= 1 && (pending_debug & ((1U << 12) | (1U << 14))) != 0) return Result::Waiting;
    if (state.attempts == ~u64{0} || (!retry && state.event_id == ~u64{0}) || !authorized()) return Fail(state);
    if (!retry) {
        if (ops.Claim() != 1 || !Owner(state, expected) || !Match(state, ticket)) return Fail(state);
        ++state.event_id;
    }
    ++state.attempts;
    state.armed_attempt = state.attempts;
    state.sequence = expected.sequence;
    state.phase = Phase::Armed;
    const auto armed = Freeze(state);
    const auto stable = [&]() { return ops.Identity() && Owner(state, expected) && Match(state, armed); };
    const auto write = [&](u32 field, u64 value) {
        u64 observed = 0;
        return ops.Write(field, value) && ops.Read(field, observed) && observed == value && stable();
    };
    // vNMI0 injection does not establish blocking, unlike a physical NMI
    const u64 target = virtual_nmi ? blocking & ~8ULL : blocking | 8U;
    if (!stable() || (target != blocking && !write(kVmcsFieldGuestInterruptibilityInfo, target)) ||
        !write(kVmcsFieldVmentryIntrInfo, 0x80000202U)) return Fail(state);
    return Result::Armed;
}

template <typename Ops>
NativeNmiDeliveryResult ObserveNativeNmiDelivery(Ops& ops, NativeNmiDelivery& state,
    const NativeNmiBinding& binding, u32 raw_reason) {
    using namespace native_nmi_detail;
    using Phase = NativeNmiDeliveryPhase;
    using Result = NativeNmiDeliveryResult;
    const auto expected = binding;
    if (!Owner(state, expected) || state.phase == Phase::Failed) return Fail(state);
    if (state.phase == Phase::Idle) return state.armed_attempt == 0 ? Result::Idle : Fail(state);
    if (state.phase == Phase::Retry) return Result::Incomplete;
    if (state.phase != Phase::Armed || state.event_id == 0 || state.armed_attempt == 0 ||
        state.armed_attempt > state.attempts || state.sequence != expected.sequence) return Fail(state);
    const auto ticket = Freeze(state);
    const auto authorized = [&]() { return ops.Identity() && Owner(state, expected) && Match(state, ticket); };
    if (!authorized()) return Fail(state);
    if ((raw_reason & (1U << 31)) != 0) return Result::Incomplete;
    const u32 reason = raw_reason & 0xFFFFU;
    if (reason == 2 || reason == 33 || reason == 34 || reason == 41) return Fail(state);
    u64 entry = 0, event = 0, vectoring = 0;
    if (!ops.Read(kVmcsFieldVmentryIntrInfo, entry) || !ops.Read(kVmcsFieldVmExitIntrInfo, event) ||
        !ops.Read(kVmcsFieldVmExitIdtVectoringInfo, vectoring) || !authorized() ||
        entry > 0xFFFFFFFFULL || event > 0xFFFFFFFFULL || vectoring > 0xFFFFFFFFULL || (entry & (1U << 31)) != 0)
        return Fail(state);
    if (reason == 0 && ((event & (1U << 31)) == 0 || (event & 0x800007FFU) == 0x80000308U)) return Fail(state);
    if ((vectoring & (1U << 31)) != 0) {
        if ((vectoring & 0x80000FFFU) != 0x80000202U) return Fail(state);
        state.phase = Phase::Retry;
        return Result::Retry;
    }
    // only the software-owned attempt is acknowledged; a new pending event is separate
    state.armed_attempt = 0;
    state.phase = Phase::Idle;
    return Result::Delivered;
}

}  // namespace knhv
