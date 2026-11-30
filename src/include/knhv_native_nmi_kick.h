#pragma once

#include "knhv_native_nmi_window.h"
#include "knhv_native_vmexit.h"
#include "knhv_native_vm_entry.h"

namespace knhv {

constexpr u64 kNativeNmiKickSignature = 0x4B4E48564E4D494BULL;
constexpr u32 kNativeNmiKickOffset = kNativeNmiDeliveryOffset + sizeof(NativeNmiDelivery);
constexpr u32 kNativeNmiTimer = 1U << 6;
constexpr u32 kNativeNmiSaveTimer = 1U << 22;
constexpr u32 kNativeNmiTimerField = 0x482EU;
constexpr u32 kNativeNmiMonitorTrap = 1U << 27;
enum class NativeNmiKickPhase : u32 {
    Idle, Armed, Claimed, Reflected, Failed, Stepping, Stepped, TimerBoundary, AckArmed, AckBoundary
};
enum class NativeNmiKickResult : u32 { Idle, Deferred, Armed, Reflect, Failed, Continue };

struct NativeNmiKickBinding {
    u64 owner = 0, idt = 0, frame = 0, vmcs01 = 0, vmcs02 = 0;
    u64 epoch = 0, sequence = 0, generation = 0;
    u32 cpu = ~u32{0}, model_generation = 0;
};
struct NativeNmiKick {
    static void* operator new(std::size_t, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}
    u64 signature = 0;
    u32 size = 0, version = 0;
    NativeNmiKickBinding binding{};
    NativeNmiKickPhase phase = NativeNmiKickPhase::Idle;
    u32 virtual_pin = 0, physical_pin = 0, physical_exit = 0;
    u64 pin_capability = 0, exit_capability = 0, last_capture = 0, claimed_capture = 0;
    u32 physical_primary = 0, step_ready = 0;
    u64 primary_capability = 0, step_capture = 0;
    u64 reserved[4]{};
};
static_assert(sizeof(NativeNmiKick) == 0xC0);
static_assert(kNativeNmiKickOffset == 0x1100);
static_assert(kNativeNmiKickOffset + sizeof(NativeNmiKick) <= kNativeHostIdtBytes);
static_assert(offsetof(NativeNmiKick, binding) == 0x10);
static_assert(offsetof(NativeNmiKickBinding, owner) == 0x00);
static_assert(offsetof(NativeNmiKickBinding, idt) == 0x08);
static_assert(offsetof(NativeNmiKickBinding, frame) == 0x10);
static_assert(offsetof(NativeNmiKickBinding, vmcs01) == 0x18);
static_assert(offsetof(NativeNmiKickBinding, vmcs02) == 0x20);
static_assert(offsetof(NativeNmiKickBinding, epoch) == 0x28);
static_assert(offsetof(NativeNmiKickBinding, sequence) == 0x30);
static_assert(offsetof(NativeNmiKickBinding, generation) == 0x38);
static_assert(offsetof(NativeNmiKickBinding, cpu) == 0x40);
static_assert(offsetof(NativeNmiKickBinding, model_generation) == 0x44);
static_assert(offsetof(NativeNmiKick, phase) == 0x58);
static_assert(offsetof(NativeNmiKick, virtual_pin) == 0x5C);
static_assert(offsetof(NativeNmiKick, physical_pin) == 0x60);
static_assert(offsetof(NativeNmiKick, physical_exit) == 0x64);
static_assert(offsetof(NativeNmiKick, pin_capability) == 0x68);
static_assert(offsetof(NativeNmiKick, exit_capability) == 0x70);
static_assert(offsetof(NativeNmiKick, last_capture) == 0x78);
static_assert(offsetof(NativeNmiKick, claimed_capture) == 0x80);
static_assert(offsetof(NativeNmiKick, physical_primary) == 0x88);
static_assert(offsetof(NativeNmiKick, step_ready) == 0x8C);
static_assert(offsetof(NativeNmiKick, primary_capability) == 0x90);
static_assert(offsetof(NativeNmiKick, step_capture) == 0x98);
static_assert(offsetof(NativeNmiKick, reserved) == 0xA0);

struct NativeNmiStepView {
    const NativeNmiKick* state = nullptr;
    NativeNmiKickBinding binding{};
    u64 serial = 0;
};

namespace native_nmi_kick_detail {
inline bool Base(const NativeNmiKickBinding& a, const NativeNmiKickBinding& b) {
    return a.owner == b.owner && a.idt == b.idt && a.frame == b.frame && a.vmcs01 == b.vmcs01 && a.cpu == b.cpu;
}
inline bool Match(const NativeNmiKickBinding& a, const NativeNmiKickBinding& b) {
    return Base(a, b) && a.vmcs02 == b.vmcs02 && a.epoch == b.epoch && a.sequence == b.sequence &&
        a.generation == b.generation && a.model_generation == b.model_generation;
}
inline bool Address(const NativeNmiKick& state, const NativeNmiKickBinding& b) {
    return b.owner != 0 && (b.owner & 7U) == 0 && b.idt != 0 && (b.idt & 7U) == 0 &&
        b.idt <= ~u64{0} - kNativeNmiKickOffset && reinterpret_cast<u64>(&state) == b.idt + kNativeNmiKickOffset &&
        b.frame != 0 && (b.frame & 63U) == 0 && IsNativeVmcsFrame(b.vmcs01) && b.cpu < kVmxCapabilityMaxProcessors;
}
inline bool Reserved(const NativeNmiKick& state) {
    for (const auto value : state.reserved) if (value != 0) return false;
    return true;
}
inline bool Owner(const NativeNmiKick& state, const NativeNmiKickBinding& b) {
    return Address(state, b) && state.signature == kNativeNmiKickSignature && state.size == sizeof(state) &&
        state.version == 1 && Base(state.binding, b) && Reserved(state);
}
inline bool CompleteBinding(const NativeNmiKickBinding& b) {
    return IsNativeVmcsFrame(b.vmcs02) && b.vmcs02 != b.vmcs01 && b.epoch != 0 && b.sequence != 0 && b.generation != 0;
}
inline bool Bound(const NativeNmiKick& state, const NativeNmiKickBinding& b) {
    return Owner(state, b) && Match(state.binding, b) && CompleteBinding(b);
}
inline bool StepPolicy(const NativeNmiKick& state) {
    const bool receipt = state.phase == NativeNmiKickPhase::Stepped || state.phase == NativeNmiKickPhase::TimerBoundary ||
        state.phase == NativeNmiKickPhase::AckBoundary;
    if (receipt != (state.step_capture != 0)) return false;
    if (state.step_ready == 0) return state.physical_primary == 0 && state.primary_capability == 0 &&
        state.phase != NativeNmiKickPhase::Stepped;
    const u32 low = static_cast<u32>(state.primary_capability), high = static_cast<u32>(state.primary_capability >> 32);
    return state.step_ready == 1 && (low & ~high) == 0 &&
        (state.physical_primary & low) == low && (state.physical_primary & ~high) == 0;
}
inline bool Capable(const NativeNmiKick& state) {
    const u32 pin_low = static_cast<u32>(state.pin_capability), pin_high = static_cast<u32>(state.pin_capability >> 32);
    const u32 exit_low = static_cast<u32>(state.exit_capability), exit_high = static_cast<u32>(state.exit_capability >> 32);
    return StepPolicy(state) && (pin_low & ~pin_high) == 0 && (exit_low & ~exit_high) == 0 &&
        (pin_high & kNativeNmiTimer) != 0 && (pin_low & kNativeNmiTimer) == 0 && (exit_low & kNativeNmiSaveTimer) == 0 &&
        (state.physical_pin & pin_low) == pin_low && (state.physical_pin & ~pin_high) == 0 &&
        (state.physical_exit & exit_low) == exit_low && (state.physical_exit & ~exit_high) == 0 &&
        (state.physical_pin & kNativeNmiTimer) == 0 && (state.physical_exit & kNativeNmiSaveTimer) == 0 &&
        state.physical_pin == state.virtual_pin && (state.virtual_pin & ~0x3EU) == 0 &&
        ((state.virtual_pin & (1U << 5)) == 0 || (state.virtual_pin & (1U << 3)) != 0);
}
inline NativeNmiKickResult Fail(NativeNmiKick& state) {
    state.phase = NativeNmiKickPhase::Failed;
    return NativeNmiKickResult::Failed;
}
inline bool Same(const NativeNmiKick& a, const NativeNmiKick& b) {
    return Match(a.binding, b.binding) && a.signature == b.signature && a.size == b.size && a.version == b.version &&
        a.phase == b.phase && a.virtual_pin == b.virtual_pin && a.physical_pin == b.physical_pin &&
        a.physical_exit == b.physical_exit && a.pin_capability == b.pin_capability && a.exit_capability == b.exit_capability &&
        a.last_capture == b.last_capture && a.claimed_capture == b.claimed_capture &&
        a.physical_primary == b.physical_primary && a.step_ready == b.step_ready &&
        a.primary_capability == b.primary_capability && a.step_capture == b.step_capture && Reserved(a) && Reserved(b);
}
inline bool Deliverable(u32 pin, u64 blocking, u64 activity) {
    return (blocking & 3U) == 0 &&
        ((pin & (1U << 5)) != 0 || (blocking & 8U) == 0) && activity != 3;
}
inline bool StepSupported(const NativeNmiKick& state) {
    return state.step_ready == 1 && (state.physical_primary & kNativeNmiMonitorTrap) == 0 &&
        (static_cast<u32>(state.primary_capability >> 32) & kNativeNmiMonitorTrap) != 0;
}
inline bool CanStep(const NativeNmiKick& state, u64 blocking, u64 activity) {
    const bool direct = (state.virtual_pin & (1U << 3)) == 0;
    return StepSupported(state) &&
        ((blocking & 3U) != 0 || (direct && (blocking & 8U) != 0)) &&
        (direct || (state.virtual_pin & (1U << 5)) != 0 || (blocking & 8U) == 0) && activity == 0;
}
}  // namespace native_nmi_kick_detail

inline bool CanDeferNativeNmiHostConfirmation(const NativeNmiKick& state, const NativeNmiKickBinding& binding,
    const NativeVmEntryControl& control) {
    using namespace native_nmi_kick_detail;
    return Bound(state, binding) && Capable(state) &&
        (state.phase == NativeNmiKickPhase::Armed || state.phase == NativeNmiKickPhase::Stepping ||
         state.phase == NativeNmiKickPhase::AckArmed) &&
        control.phase == NativeVmEntryPhase::Pending02 && control.sequence == binding.sequence &&
        control.original_vmcs == binding.vmcs01 && IsNativeVmEntryControlValid(control, binding.owner, binding.vmcs02);
}

inline bool InitializeNativeNmiKick(NativeNmiKick& state, const NativeNmiKickBinding& base) {
    const NativeNmiKick virgin{};
    if (!native_nmi_kick_detail::Same(state, virgin) || !native_nmi_kick_detail::Address(state, base)) return false;
    state.binding = base;
    state.size = sizeof(state);
    state.version = 1;
    state.signature = kNativeNmiKickSignature;
    return true;
}
inline bool CanReleaseNativeNmiKick(const NativeNmiKick& state, const NativeNmiKickBinding& base) {
    return native_nmi_kick_detail::Same(state, NativeNmiKick{}) || (native_nmi_kick_detail::Owner(state, base) &&
        native_nmi_kick_detail::StepPolicy(state) && state.phase == NativeNmiKickPhase::Idle && state.claimed_capture == 0);
}
inline bool ConfigureNativeNmiKick(NativeNmiKick& state, const NativeNmiKickBinding& binding,
    u32 pin, u32 exit, u64 pin_capability, u64 exit_capability) {
    using namespace native_nmi_kick_detail;
    if (!Owner(state, binding) || !CompleteBinding(binding) || state.phase != NativeNmiKickPhase::Idle || state.claimed_capture != 0)
        return false;
    auto next = state;
    next.binding = binding;
    next.virtual_pin = next.physical_pin = pin;
    next.physical_exit = exit;
    next.pin_capability = pin_capability;
    next.exit_capability = exit_capability;
    next.last_capture = 0;
    next.step_capture = 0;
    if (!Capable(next)) return false;
    state = next;
    return true;
}

inline bool ConfigureNativeNmiStep(NativeNmiKick& state, const NativeNmiKickBinding& binding, u32 primary, u64 capability) {
    using namespace native_nmi_kick_detail;
    if (!Bound(state, binding) || !Capable(state) || state.phase != NativeNmiKickPhase::Idle || state.claimed_capture != 0)
        return false;
    auto next = state;
    next.physical_primary = primary;
    next.primary_capability = capability;
    next.step_ready = 1;
    next.step_capture = 0;
    if (!StepPolicy(next)) return false;
    state = next;
    return true;
}

template <typename Ops>
NativeNmiKickResult PrepareNativeNmiKick(Ops& ops, NativeNmiKick& state, const NativeNmiKickBinding& binding) {
    using namespace native_nmi_kick_detail;
    if (!Bound(state, binding) || state.phase != NativeNmiKickPhase::Idle || state.claimed_capture != 0) return Fail(state);
    const u64 pending = ops.Pending();
    if (pending > 1) return Fail(state);
    if (pending == 0) return NativeNmiKickResult::Idle;
    auto frozen = state;
    const auto authorized = [&]() { return ops.Identity() && Bound(state, binding) && Same(state, frozen) && Capable(state); };
    u64 current = 0, pin = 0, exit = 0, blocking = 0, activity = 0;
    if (!authorized() || !ops.ReadCurrent(current) || current != binding.vmcs02 ||
        !ops.Read(kVmcsFieldPinControls, pin) || pin != state.physical_pin ||
        !ops.Read(kVmcsFieldExitControls, exit) || exit != state.physical_exit ||
        !ops.Read(kVmcsFieldGuestInterruptibilityInfo, blocking) || !ops.Read(kVmcsFieldGuestActivityState, activity) ||
        blocking > 0xFFFFFFFFULL || activity > 0xFFFFFFFFULL) return Fail(state);
    if (!authorized()) return Fail(state);
    bool stepping = false;
    if (CanStep(state, blocking, activity)) {
        u64 primary = 0, event = 0;
        if (!ops.Read(kVmcsFieldPrimaryControls, primary) || primary != state.physical_primary ||
            !ops.Read(kVmcsFieldVmentryIntrInfo, event) || event > 0xFFFFFFFFULL || !authorized()) return Fail(state);
        stepping = (event & 0x800007FFU) != 0x80000700U;
    }
    if (!stepping && !Deliverable(state.virtual_pin, blocking, activity)) {
        if (!ops.ReadCurrent(current) || current != binding.vmcs02 || !authorized()) return Fail(state);
        return NativeNmiKickResult::Deferred;
    }
    state.phase = stepping ? NativeNmiKickPhase::Stepping : NativeNmiKickPhase::Armed;
    frozen = state;
    const auto write = [&](u32 field, u64 value) {
        u64 actual = 0;
        return ops.Write(field, value) && ops.Read(field, actual) && actual == value && authorized();
    };
    const bool written = stepping ? write(kVmcsFieldPrimaryControls, state.physical_primary | kNativeNmiMonitorTrap) :
        write(kNativeNmiTimerField, 0) && write(kVmcsFieldPinControls, pin | kNativeNmiTimer);
    if (!written ||
        !ops.ReadCurrent(current) || current != binding.vmcs02 || !authorized()) return Fail(state);
    return NativeNmiKickResult::Armed;
}

inline bool IsNativeNmiStepSource(const NativeNmiStepView& view, const NativeVmexitCapture& physical) {
    using namespace native_nmi_kick_detail;
    if (view.state == nullptr) return false;
    const auto& state = *view.state;
    u64 raw = 0, vectoring = 0, event = 0, activity = 0, blocking = 0;
    return Bound(state, view.binding) && Capable(state) && StepSupported(state) &&
        state.phase == NativeNmiKickPhase::Stepped && state.claimed_capture == 0 &&
        (state.physical_primary & kNativeNmiMonitorTrap) == 0 && view.serial != 0 &&
        state.step_capture == view.serial && state.last_capture == view.serial &&
        physical.Succeeded() && !physical.entry_failure && (physical.raw_reason & 0xFFFFU) == 37 &&
        physical.guest.count != 0 && physical.guest.count <= kNativeVmcsImageCapacity &&
        physical.metadata.count <= kNativeVmcsImageCapacity &&
        physical.metadata.Get(kVmcsFieldExitReason, raw) && raw == physical.raw_reason &&
        physical.metadata.Get(kVmcsFieldVmExitIdtVectoringInfo, vectoring) && vectoring <= 0xFFFFFFFFULL &&
        (vectoring & (1U << 31)) == 0 && physical.metadata.Get(kVmcsFieldVmExitIntrInfo, event) &&
        event <= 0xFFFFFFFFULL && (event & (1U << 31)) == 0 &&
        physical.guest.Get(kVmcsFieldGuestActivityState, activity) && activity <= 1 &&
        physical.guest.Get(kVmcsFieldGuestInterruptibilityInfo, blocking) && blocking <= 0xFFFFFFFFULL;
}

template <typename Ops>
NativeNmiKickResult ObserveNativeNmiStep(Ops& ops, NativeNmiKick& state, const NativeNmiKickBinding& binding,
    const NativeVmexitCapture& physical, u64 serial) {
    using namespace native_nmi_kick_detail;
    const auto frozen = state;
    const auto authorized = [&]() { return ops.Identity() && Bound(state, binding) && Same(state, frozen) && Capable(state); };
    u64 current = 0, pin = 0, exit = 0, primary = 0, observed = 0;
    if (!authorized() || !StepSupported(state) ||
        !ops.ReadCurrent(current) || current != binding.vmcs02 ||
        !ops.Read(kVmcsFieldPinControls, pin) || pin != state.physical_pin ||
        !ops.Read(kVmcsFieldExitControls, exit) || exit != state.physical_exit ||
        !ops.Read(kVmcsFieldPrimaryControls, primary) || primary != (state.physical_primary | kNativeNmiMonitorTrap) ||
        !ops.Write(kVmcsFieldPrimaryControls, state.physical_primary) || !ops.Read(kVmcsFieldPrimaryControls, observed) ||
        observed != state.physical_primary || !ops.ReadCurrent(current) || current != binding.vmcs02 || !authorized()) return Fail(state);
    state.last_capture = serial;
    state.step_capture = 0;
    state.phase = NativeNmiKickPhase::Idle;
    if (physical.entry_failure || (physical.raw_reason & 0xFFFFU) != 37) return NativeNmiKickResult::Idle;
    state.phase = NativeNmiKickPhase::Stepped;
    state.step_capture = serial;
    if (!IsNativeNmiStepSource({&state, binding, serial}, physical)) return Fail(state);
    return NativeNmiKickResult::Continue;
}

template <typename Ops>
NativeNmiKickResult ObserveNativeNmiKick(Ops& ops, NativeNmiKick& state, const NativeNmiKickBinding& binding,
    const NativeVmexitCapture& physical, u64 serial) {
    using namespace native_nmi_kick_detail;
    u64 raw = 0;
    if (!Bound(state, binding) || !physical.Succeeded() || serial == 0 || serial <= state.last_capture ||
        !physical.metadata.Get(kVmcsFieldExitReason, raw) || raw != physical.raw_reason ||
        physical.entry_failure != ((physical.raw_reason & (1U << 31)) != 0) || state.claimed_capture != 0 ||
        (state.phase != NativeNmiKickPhase::Idle && state.phase != NativeNmiKickPhase::Armed &&
         state.phase != NativeNmiKickPhase::Stepping && state.phase != NativeNmiKickPhase::AckArmed)) return Fail(state);
    if (state.phase == NativeNmiKickPhase::Stepping) return ObserveNativeNmiStep(ops, state, binding, physical, serial);
    const bool timer_exit = !physical.entry_failure && (physical.raw_reason & 0xFFFFU) == 52;
    if (state.phase == NativeNmiKickPhase::Idle) {
        if (timer_exit) return Fail(state);
        state.last_capture = serial;
        return NativeNmiKickResult::Idle;
    }
    const bool ack = state.phase == NativeNmiKickPhase::AckArmed;
    const auto frozen = state;
    const auto authorized = [&]() { return ops.Identity() && Bound(state, binding) && Same(state, frozen) && Capable(state); };
    u64 current = 0, pin = 0, exit = 0, observed = 0;
    if (!authorized() || !ops.ReadCurrent(current) || current != binding.vmcs02 ||
        !ops.Read(kVmcsFieldPinControls, pin) || pin != (state.physical_pin | kNativeNmiTimer) ||
        !ops.Read(kVmcsFieldExitControls, exit) || exit != state.physical_exit ||
        !ops.Write(kVmcsFieldPinControls, state.physical_pin) || !ops.Read(kVmcsFieldPinControls, observed) ||
        observed != state.physical_pin || !ops.ReadCurrent(current) || current != binding.vmcs02 || !authorized()) return Fail(state);
    state.last_capture = serial;
    state.phase = NativeNmiKickPhase::Idle;
    if (!timer_exit) return NativeNmiKickResult::Idle;
    u64 vectoring = 0, blocking = 0, activity = 0;
    if (!physical.metadata.Get(kVmcsFieldVmExitIdtVectoringInfo, vectoring) || (vectoring & (1U << 31)) != 0 ||
        !physical.guest.Get(kVmcsFieldGuestInterruptibilityInfo, blocking) ||
        !physical.guest.Get(kVmcsFieldGuestActivityState, activity) || blocking > 0xFFFFFFFFULL || activity > 2 ||
        (!ack && !Deliverable(state.virtual_pin, blocking, activity))) return Fail(state);
    if (ack || (state.virtual_pin & (1U << 3)) == 0) {
        state.step_capture = serial;
        state.phase = ack ? NativeNmiKickPhase::AckBoundary : NativeNmiKickPhase::TimerBoundary;
        return NativeNmiKickResult::Continue;
    }
    // the held claim outlives reflection and is confirmed only by a later normal01 exit
    state.phase = NativeNmiKickPhase::Claimed;
    state.claimed_capture = serial;
    const auto claim = state;
    if (ops.Claim() != 1 || !ops.Identity() || !Bound(state, binding) || !Same(state, claim)) return Fail(state);
    return NativeNmiKickResult::Reflect;
}

template <typename Ops>
bool CompleteNativeNmiStep(Ops& ops, NativeNmiKick& state, const NativeNmiKickBinding& binding,
    const NativeVmexitCapture& physical, u64 serial) {
    using namespace native_nmi_kick_detail;
    const auto frozen = state;
    u64 current = 0;
    if (!IsNativeNmiStepSource({&state, binding, serial}, physical) ||
        !ops.ContinuationComplete(binding.sequence, serial) || !ops.ReadCurrent(current) || current != binding.vmcs02 ||
        !Bound(state, binding) || !Same(state, frozen) ||
        !IsNativeNmiStepSource({&state, binding, serial}, physical)) { Fail(state); return false; }
    state.step_capture = 0;
    state.phase = NativeNmiKickPhase::Idle;
    return true;
}

inline bool IsNativeNmiKickReflectionSource(const NativeNmiKick& state, const NativeNmiKickBinding& binding,
    const NativeVmexitCapture& physical, u64 serial) {
    using namespace native_nmi_kick_detail;
    u64 raw = 0, vectoring = 0, blocking = 0, activity = 0;
    if (!Bound(state, binding) || state.phase != NativeNmiKickPhase::Claimed || !Capable(state) ||
        (state.virtual_pin & (1U << 3)) == 0 ||
        serial == 0 || state.claimed_capture != serial || state.last_capture != serial ||
        !physical.Succeeded() || physical.entry_failure || (physical.raw_reason & 0xFFFFU) != 52 ||
        physical.guest.count == 0 || physical.guest.count > kNativeVmcsImageCapacity ||
        physical.metadata.count > kNativeVmcsImageCapacity ||
        !physical.metadata.Get(kVmcsFieldExitReason, raw) || raw != physical.raw_reason ||
        !physical.metadata.Get(kVmcsFieldVmExitIdtVectoringInfo, vectoring) || (vectoring & (1U << 31)) != 0 ||
        !physical.guest.Get(kVmcsFieldGuestInterruptibilityInfo, blocking) ||
        !physical.guest.Get(kVmcsFieldGuestActivityState, activity) || !Deliverable(state.virtual_pin, blocking, activity)) return false;
    return true;
}

inline bool BuildNativeNmiKickReflection(const NativeNmiKick& state, const NativeNmiKickBinding& binding,
    const NativeVmexitCapture& physical, u64 serial, NativeVmexitCapture& projected) {
    if (&physical == &projected) return false;
    projected = {};
    if (!IsNativeNmiKickReflectionSource(state, binding, physical, serial)) return false;
    projected = physical;
    projected.raw_reason = 0;
    projected.metadata.count = 0;
    return projected.metadata.Put(kVmcsFieldExitReason, 0) && projected.metadata.Put(kVmcsFieldExitQualification, 0) &&
        projected.metadata.Put(kVmcsFieldVmExitIntrInfo, 0x80000202U) && projected.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0);
}

template <typename Ops>
bool MarkNativeNmiKickReflected(Ops& ops, NativeNmiKick& state, const NativeNmiKickBinding& binding, u64 serial) {
    using namespace native_nmi_kick_detail;
    const auto frozen = state;
    u64 current = 0;
    if (!Bound(state, binding) || !Capable(state) || state.phase != NativeNmiKickPhase::Claimed ||
        state.claimed_capture != serial || state.last_capture != serial || serial == 0 ||
        !ops.ReflectionComplete(binding.sequence, serial) || !ops.ReadCurrent(current) || current != binding.vmcs01 ||
        !Bound(state, binding) || !Same(state, frozen)) { Fail(state); return false; }
    state.phase = NativeNmiKickPhase::Reflected;
    return true;
}

inline bool MatchNativeNmiKickProjection(const NativeNmiKick& state, const NativeNmiKickBinding& binding,
    const NativeVmexitCapture& physical, u64 serial, const NativeVmexitCapture& projected) {
    if (!IsNativeNmiKickReflectionSource(state, binding, physical, serial) ||
        !projected.Succeeded() || projected.entry_failure || projected.raw_reason != 0 || projected.metadata.count != 4 ||
        projected.guest.count != physical.guest.count || projected.guest.count > kNativeVmcsImageCapacity ||
        projected.physical_entry_known != physical.physical_entry_known ||
        projected.physical_entry_controls != physical.physical_entry_controls) return false;
    for (u32 index = 0; index < projected.guest.count; ++index) {
        const auto& actual = projected.guest.fields[index];
        const auto& expected = physical.guest.fields[index];
        if (actual.field != expected.field || actual.value != expected.value) return false;
    }
    constexpr u32 fields[] = {kVmcsFieldExitReason, kVmcsFieldExitQualification,
        kVmcsFieldVmExitIntrInfo, kVmcsFieldVmExitIdtVectoringInfo};
    for (const u32 field : fields) {
        u64 value = 0;
        if (!projected.metadata.Get(field, value) || value != (field == kVmcsFieldVmExitIntrInfo ? 0x80000202U : 0)) return false;
    }
    return true;
}

template <typename Ops>
bool ConfirmNativeNmiKickHostEntry(Ops& ops, NativeNmiKick& state, const NativeNmiKickBinding& binding) {
    using namespace native_nmi_kick_detail;
    if (!Bound(state, binding) || !Capable(state) || state.phase != NativeNmiKickPhase::Reflected ||
        state.claimed_capture == 0 || state.last_capture != state.claimed_capture) { Fail(state); return false; }
    const auto frozen = state;
    u64 current = 0, reason = 0, vectoring = 0, event = 0;
    if (!ops.ReflectionComplete(binding.sequence, state.claimed_capture) || !ops.ReadCurrent(current) || current != binding.vmcs01 ||
        !ops.Read(kVmcsFieldExitReason, reason) || reason > 0xFFFFFFFFULL) { Fail(state); return false; }
    if ((reason & (1U << 31)) != 0) return Bound(state, binding) && Same(state, frozen);
    const auto basic = reason & 0xFFFFU;
    if (basic == 2 || basic == 33 || basic == 34 || basic == 41 ||
        !ops.Read(kVmcsFieldVmExitIdtVectoringInfo, vectoring) ||
        !ops.Read(kVmcsFieldVmExitIntrInfo, event) || vectoring > 0xFFFFFFFFULL || event > 0xFFFFFFFFULL ||
        (vectoring & (1U << 31)) != 0 || (basic == 0 && (event & (1U << 31)) == 0) ||
        ((reason & 0xFFFFU) == 0 && (event & 0x800007FFU) == 0x80000308U) ||
        !ops.ReflectionComplete(binding.sequence, state.claimed_capture) || !ops.ReadCurrent(current) || current != binding.vmcs01 ||
        !Bound(state, binding) || !Same(state, frozen)) { Fail(state); return false; }
    state.claimed_capture = 0;
    state.phase = NativeNmiKickPhase::Idle;
    return true;
}

}  // namespace knhv
