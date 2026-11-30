#pragma once

#include "knhv_native_nmi_kick.h"
#include "knhv_native_exception_policy.h"

namespace knhv {
constexpr u64 kNativeNmiInjectionSignature = 0x4B4E48564E4D494AULL;
constexpr u32 kNativeNmiInjectionOffset = kNativeNmiKickOffset + sizeof(NativeNmiKick);
enum class NativeNmiInjectionPhase : u32 { Idle, Claimed, Armed, Failed, TransferPending, Transferred };
enum class NativeNmiInjectionResult : u32 { Idle, Claimed, Armed, Delivered, Incomplete, Failed, Transfer, Transferred };

struct NativeNmiTransferPolicy {
    NativeExceptionPolicy exceptions{};
    u32 secondary = 0;
};

inline bool IsNativeNmiVectoringCapture(const NativeVmexitCapture& physical, const NativeNmiTransferPolicy& policy) {
    u64 raw = 0, vectoring = 0, event = 0, qualification = 0, blocking = 0, address = 0;
    if (!physical.Succeeded() || physical.entry_failure || (physical.raw_reason & 0x80010000U) != 0 ||
        physical.guest.count == 0 || physical.guest.count > kNativeVmcsImageCapacity ||
        physical.metadata.count == 0 || physical.metadata.count > kNativeVmcsImageCapacity ||
        !physical.metadata.Get(kVmcsFieldExitReason, raw) || raw != physical.raw_reason ||
        !physical.metadata.Get(kVmcsFieldVmExitIdtVectoringInfo, vectoring) || vectoring > 0xFFFFFFFFULL ||
        (vectoring & ~0x1000ULL) != 0x80000202U ||
        !physical.metadata.Get(kVmcsFieldVmExitIntrInfo, event) || event > 0xFFFFFFFFULL ||
        !physical.metadata.Get(kVmcsFieldExitQualification, qualification) ||
        !physical.guest.Get(kVmcsFieldGuestInterruptibilityInfo, blocking) || blocking > 0xFFFFFFFFULL) return false;
    const u32 reason = physical.raw_reason & 0xFFFFU;
    if (reason == 0) return (event & 0x700U) == 0x300U && (event & 0xFFU) != 8 &&
        ClassifyNativeExceptionExit(physical, policy.exceptions) == NativeExceptionOwner::L1;
    if ((event & (1U << 31)) != 0) return false;
    if (reason == 9) return ((qualification >> 30) & 3U) == 3;
    if ((reason != 48 && reason != 49) || (policy.secondary & (1U << 1)) == 0 ||
        !physical.metadata.Get(kVmcsFieldGuestPhysicalAddress, address)) return false;
    return reason != 48 || (qualification & (1U << 7)) == 0 ||
        physical.metadata.Get(kVmcsFieldGuestLinearAddress, address);
}

struct NativeNmiInjection {
    static void* operator new(std::size_t, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}
    u64 signature = 0;
    u32 size = 0, version = 0;
    NativeNmiKickBinding binding{};
    NativeNmiInjectionPhase phase = NativeNmiInjectionPhase::Idle;
    u32 reserved0 = 0;
    u64 origin_capture = 0, last_capture = 0, reserved[2]{};
};
static_assert(sizeof(NativeNmiInjection) == 0x80);
static_assert(kNativeNmiInjectionOffset == 0x11C0);
static_assert(kNativeNmiInjectionOffset + sizeof(NativeNmiInjection) <= kNativeHostIdtBytes);
static_assert(offsetof(NativeNmiInjection, binding) == 0x10);
static_assert(offsetof(NativeNmiInjection, phase) == 0x58);
static_assert(offsetof(NativeNmiInjection, reserved0) == 0x5C);
static_assert(offsetof(NativeNmiInjection, origin_capture) == 0x60);
static_assert(offsetof(NativeNmiInjection, last_capture) == 0x68);
static_assert(offsetof(NativeNmiInjection, reserved) == 0x70);
struct NativeNmiInjectionView {
    const NativeNmiInjection* state = nullptr;
    NativeNmiKickBinding binding{};
    u64 serial = 0;
};

namespace native_nmi_injection_detail {
inline bool Same(const NativeNmiInjection& a, const NativeNmiInjection& b) {
    return native_nmi_kick_detail::Match(a.binding, b.binding) && a.signature == b.signature && a.size == b.size &&
        a.version == b.version && a.phase == b.phase && a.reserved0 == b.reserved0 && a.origin_capture == b.origin_capture &&
        a.last_capture == b.last_capture && a.reserved[0] == b.reserved[0] && a.reserved[1] == b.reserved[1];
}
inline bool Address(const NativeNmiInjection& state, const NativeNmiKickBinding& b) {
    return b.idt != 0 && (b.idt & 7U) == 0 && b.idt <= ~u64{0} - kNativeNmiInjectionOffset &&
        reinterpret_cast<u64>(&state) == b.idt + kNativeNmiInjectionOffset && b.owner != 0 && (b.owner & 7U) == 0 &&
        b.frame != 0 && (b.frame & 63U) == 0 && IsNativeVmcsFrame(b.vmcs01) && b.cpu < kVmxCapabilityMaxProcessors;
}
inline bool Owner(const NativeNmiInjection& state, const NativeNmiKickBinding& b) {
    return Address(state, b) && state.signature == kNativeNmiInjectionSignature && state.size == sizeof(state) &&
        state.version == 1 && native_nmi_kick_detail::Base(state.binding, b) && state.reserved0 == 0 &&
        state.reserved[0] == 0 && state.reserved[1] == 0;
}
inline bool Bound(const NativeNmiInjection& state, const NativeNmiKickBinding& b) {
    return Owner(state, b) && native_nmi_kick_detail::Match(state.binding, b) && native_nmi_kick_detail::CompleteBinding(b);
}
inline NativeNmiInjectionResult Fail(NativeNmiInjection& state) {
    state.phase = NativeNmiInjectionPhase::Failed;
    return NativeNmiInjectionResult::Failed;
}
}  // namespace native_nmi_injection_detail

inline bool InitializeNativeNmiInjection(NativeNmiInjection& state, const NativeNmiKickBinding& base) {
    if (!native_nmi_injection_detail::Same(state, NativeNmiInjection{}) || !native_nmi_injection_detail::Address(state, base))
        return false;
    state.signature = kNativeNmiInjectionSignature;
    state.size = sizeof(state);
    state.version = 1;
    state.binding = base;
    return true;
}
inline bool CanReleaseNativeNmiInjection(const NativeNmiInjection& state, const NativeNmiKickBinding& base) {
    return native_nmi_injection_detail::Same(state, NativeNmiInjection{}) ||
        (native_nmi_injection_detail::Owner(state, base) && state.phase == NativeNmiInjectionPhase::Idle && state.origin_capture == 0);
}
inline bool ConfigureNativeNmiInjection(NativeNmiInjection& state, const NativeNmiKickBinding& binding) {
    if (!native_nmi_injection_detail::Owner(state, binding) || !native_nmi_kick_detail::CompleteBinding(binding) ||
        state.phase != NativeNmiInjectionPhase::Idle || state.origin_capture != 0) return false;
    state.binding = binding;
    state.last_capture = 0;
    return true;
}

inline bool IsNativeNmiWakeSource(const NativeNmiStepView& view, const NativeVmexitCapture& physical) {
    using namespace native_nmi_kick_detail;
    if (IsNativeNmiStepSource(view, physical)) return true;
    if (view.state == nullptr) return false;
    const auto& state = *view.state;
    const bool ack = state.phase == NativeNmiKickPhase::AckBoundary;
    u64 raw = 0, event = 0, vectoring = 0, activity = 0, blocking = 0, pending = 0;
    return (ack || state.phase == NativeNmiKickPhase::TimerBoundary) && Bound(state, view.binding) && Capable(state) &&
        (state.virtual_pin & 0x28U) == 0 && state.claimed_capture == 0 && view.serial != 0 &&
        state.last_capture == view.serial && state.step_capture == view.serial && physical.Succeeded() &&
        IsNativeNmiBoundaryReason(state, physical) && IsNativeNmiTimerEvidence(state, physical, view.serial) &&
        physical.guest.count != 0 && physical.guest.count <= kNativeVmcsImageCapacity && physical.metadata.count <= kNativeVmcsImageCapacity &&
        physical.metadata.Get(kVmcsFieldExitReason, raw) && raw == physical.raw_reason &&
        physical.metadata.Get(kVmcsFieldVmExitIntrInfo, event) && event <= 0xFFFFFFFFULL && (event & (1U << 31)) == 0 &&
        physical.metadata.Get(kVmcsFieldVmExitIdtVectoringInfo, vectoring) && vectoring <= 0xFFFFFFFFULL && (vectoring & (1U << 31)) == 0 &&
        physical.guest.Get(kVmcsFieldGuestActivityState, activity) && activity <= 2 &&
        physical.guest.Get(kVmcsFieldGuestInterruptibilityInfo, blocking) && blocking <= 0xFFFFFFFFULL && (blocking & 3U) == 0 &&
        (ack ? activity == 0 && (blocking & 8U) != 0 : (blocking & 8U) == 0) &&
        physical.guest.Get(kVmcsFieldGuestPendingDebugExceptions, pending) && pending <= 0xFFFFFFFFULL &&
        (ack || activity == 2 || (pending & 0x5000U) == 0);
}

inline bool IsNativeNmiInjectionSource(const NativeNmiInjectionView& injection, const NativeNmiStepView& wake,
    const NativeVmexitCapture& physical) {
    return injection.state != nullptr && wake.state != nullptr &&
        native_nmi_injection_detail::Bound(*injection.state, injection.binding) &&
        native_nmi_kick_detail::Match(injection.binding, wake.binding) && IsNativeNmiWakeSource(wake, physical) &&
        wake.state->phase == NativeNmiKickPhase::TimerBoundary && injection.state->phase == NativeNmiInjectionPhase::Claimed &&
        injection.serial == wake.serial && injection.state->origin_capture == wake.serial && injection.state->last_capture == wake.serial;
}
inline bool IsNativeNmiInjectionArmed(const NativeNmiInjectionView& view) {
    return view.state != nullptr && native_nmi_injection_detail::Bound(*view.state, view.binding) &&
        view.state->phase == NativeNmiInjectionPhase::Armed && view.serial != 0 &&
        view.state->origin_capture == view.serial && view.state->last_capture == view.serial;
}

template <typename Ops>
NativeNmiInjectionResult ReserveNativeNmiInjection(Ops& ops, NativeNmiInjection& state, const NativeNmiStepView& wake,
    const NativeVmexitCapture& physical) {
    using namespace native_nmi_injection_detail;
    if (wake.state == nullptr || !IsNativeNmiWakeSource(wake, physical) || wake.state->phase != NativeNmiKickPhase::TimerBoundary ||
        !Bound(state, wake.binding) || state.phase != NativeNmiInjectionPhase::Idle || state.origin_capture != 0 ||
        wake.serial <= state.last_capture) return Fail(state);
    const auto frozen = state;
    const auto kick = *wake.state;
    u64 current = 0, entry = 0;
    if (!ops.Identity() || !ops.ReadCurrent(current) || current != wake.binding.vmcs02 ||
        !ops.Read(kVmcsFieldVmentryIntrInfo, entry) || entry > 0xFFFFFFFFULL || (entry & (1U << 31)) != 0 ||
        !Bound(state, wake.binding) || !Same(state, frozen) || !native_nmi_kick_detail::Same(*wake.state, kick)) return Fail(state);
    state.phase = NativeNmiInjectionPhase::Claimed;
    state.origin_capture = state.last_capture = wake.serial;
    const auto claimed = state;
    if (ops.Claim() != 1 || !ops.Identity() || !Bound(state, wake.binding) || !Same(state, claimed) ||
        !native_nmi_kick_detail::Same(*wake.state, kick) ||
        !IsNativeNmiInjectionSource({&state, wake.binding, wake.serial}, wake, physical)) return Fail(state);
    return NativeNmiInjectionResult::Claimed;
}

template <typename Ops>
bool MarkNativeNmiInjectionArmed(Ops& ops, NativeNmiInjection& state, const NativeNmiStepView& wake,
    const NativeVmexitCapture& physical) {
    using namespace native_nmi_injection_detail;
    const auto frozen = state;
    u64 current = 0, event = 0, blocking = 0;
    if (!IsNativeNmiInjectionSource({&state, wake.binding, wake.serial}, wake, physical) ||
        !ops.ContinuationComplete(wake.binding.sequence, wake.serial) ||
        !ops.Read(kVmcsFieldVmentryIntrInfo, event) || event != 0x80000202U ||
        !ops.Read(kVmcsFieldGuestInterruptibilityInfo, blocking) || blocking > 0xFFFFFFFFULL || (blocking & 11U) != 8 ||
        !ops.ReadCurrent(current) || current != wake.binding.vmcs02 || !ops.Identity() ||
        !Bound(state, wake.binding) || !Same(state, frozen) ||
        !IsNativeNmiInjectionSource({&state, wake.binding, wake.serial}, wake, physical)) { Fail(state); return false; }
    state.phase = NativeNmiInjectionPhase::Armed;
    return true;
}

template <typename Ops>
NativeNmiInjectionResult ObserveNativeNmiInjection(Ops& ops, NativeNmiInjection& state, const NativeNmiKickBinding& binding,
    const NativeVmexitCapture& physical, u64 serial, const NativeNmiTransferPolicy& policy = {}) {
    using namespace native_nmi_injection_detail;
    if (!Bound(state, binding)) return Fail(state);
    if (state.phase == NativeNmiInjectionPhase::Idle) return state.origin_capture == 0 ? NativeNmiInjectionResult::Idle : Fail(state);
    u64 raw = 0;
    if (!IsNativeNmiInjectionArmed({&state, binding, state.origin_capture}) || !physical.Succeeded() ||
        serial <= state.origin_capture || serial <= state.last_capture ||
        !physical.metadata.Get(kVmcsFieldExitReason, raw) || raw != physical.raw_reason ||
        physical.entry_failure != ((physical.raw_reason & (1U << 31)) != 0)) return Fail(state);
    if (physical.entry_failure) return NativeNmiInjectionResult::Incomplete;
    if (physical.guest.count == 0 || physical.guest.count > kNativeVmcsImageCapacity) return Fail(state);
    const auto frozen = state;
    u64 current = 0, entry = 0, event = 0, vectoring = 0;
    const u32 reason = physical.raw_reason & 0xFFFFU;
    if (reason == 2 || reason == 33 || reason == 34 || reason == 41 ||
        !physical.metadata.Get(kVmcsFieldVmExitIntrInfo, event) || event > 0xFFFFFFFFULL ||
        !physical.metadata.Get(kVmcsFieldVmExitIdtVectoringInfo, vectoring) || vectoring > 0xFFFFFFFFULL ||
        ((vectoring & (1U << 31)) != 0 && !IsNativeNmiVectoringCapture(physical, policy)) || (reason == 0 &&
            ((event & 0x80000700U) != 0x80000300U || (event & 0xFFU) == 8)) ||
        !ops.Identity() || !ops.ReadCurrent(current) || current != binding.vmcs02 ||
        !ops.Read(kVmcsFieldVmentryIntrInfo, entry) || entry > 0xFFFFFFFFULL || (entry & (1U << 31)) != 0 ||
        !ops.ReadCurrent(current) || current != binding.vmcs02 || !ops.Identity() || !Bound(state, binding) || !Same(state, frozen))
        return Fail(state);
    if ((vectoring & (1U << 31)) != 0) {
        if (!IsNativeNmiVectoringCapture(physical, policy)) return Fail(state);
        state.last_capture = serial;
        state.phase = NativeNmiInjectionPhase::TransferPending;
        return NativeNmiInjectionResult::Transfer;
    }
    state.origin_capture = 0;
    state.last_capture = serial;
    state.phase = NativeNmiInjectionPhase::Idle;
    return NativeNmiInjectionResult::Delivered;
}

template <typename Ops>
bool CompleteNativeNmiWake(Ops& ops, NativeNmiKick& state, const NativeNmiStepView& wake,
    const NativeVmexitCapture& physical) {
    using namespace native_nmi_kick_detail;
    if (wake.state != &state) { Fail(state); return false; }
    if (state.phase == NativeNmiKickPhase::Stepped) return CompleteNativeNmiStep(ops, state, wake.binding, physical, wake.serial);
    const auto frozen = state;
    u64 current = 0;
    if (wake.state != &state || !IsNativeNmiWakeSource(wake, physical) ||
        !ops.ContinuationComplete(wake.binding.sequence, wake.serial) || !ops.ReadCurrent(current) || current != wake.binding.vmcs02 ||
        !Bound(state, wake.binding) || !Same(state, frozen) || !IsNativeNmiWakeSource(wake, physical)) { Fail(state); return false; }
    state.step_capture = 0;
    state.mtf_fence = 0;
    state.displaced_event = 0;
    state.phase = NativeNmiKickPhase::Idle;
    return true;
}

template <typename Ops>
NativeNmiKickResult PrepareNativeNmiAckFence(Ops& ops, NativeNmiKick& state, const NativeNmiInjectionView& injection) {
    using namespace native_nmi_kick_detail;
    const auto& binding = injection.binding;
    if (ops.Pending() > 1 || !IsNativeNmiInjectionArmed(injection) || !Bound(state, binding) || !Capable(state) || state.phase != NativeNmiKickPhase::Idle ||
        state.claimed_capture != 0 || state.last_capture != injection.serial || (state.virtual_pin & 0x28U) != 0) return Fail(state);
    auto frozen = state;
    const auto inflight = *injection.state;
    const auto stable = [&]() { return ops.Identity() && Bound(state, binding) && Same(state, frozen) &&
        native_nmi_injection_detail::Same(*injection.state, inflight) && IsNativeNmiInjectionArmed(injection); };
    u64 current = 0, pin = 0, exit = 0, entry = 0, blocking = 0, activity = 0;
    if (!stable() || !ops.ReadCurrent(current) || current != binding.vmcs02 ||
        !ops.Read(kVmcsFieldPinControls, pin) || pin != state.physical_pin ||
        !ops.Read(kVmcsFieldExitControls, exit) || exit != state.physical_exit ||
        !ops.Read(kVmcsFieldVmentryIntrInfo, entry) || entry != 0x80000202U ||
        !ops.Read(kVmcsFieldGuestInterruptibilityInfo, blocking) || blocking > 0xFFFFFFFFULL || (blocking & 11U) != 8 ||
        !ops.Read(kVmcsFieldGuestActivityState, activity) || activity > 2 || !stable()) return Fail(state);
    if (state.timer_mode == 1) {
        const auto result = PrepareNativeNmiTimerFence(ops, state, binding, true);
        if (!ops.Identity() || !Bound(state, binding) ||
            !native_nmi_injection_detail::Same(*injection.state, inflight) || !IsNativeNmiInjectionArmed(injection))
            return Fail(state);
        return result;
    }
    state.phase = NativeNmiKickPhase::AckArmed;
    frozen = state;
    const auto write = [&](u32 field, u64 value) {
        u64 actual = 0;
        return ops.Write(field, value) && ops.Read(field, actual) && actual == value && stable();
    };
    if (!write(kNativeNmiTimerField, 0) || !write(kVmcsFieldPinControls, pin | kNativeNmiTimer) ||
        !ops.ReadCurrent(current) || current != binding.vmcs02 || !stable()) return Fail(state);
    return NativeNmiKickResult::Armed;
}
}  // namespace knhv
