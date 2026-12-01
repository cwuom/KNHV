#pragma once

#include <cstddef>
#include "knhv_native_launch_attempt.h"
#include "knhv_native_launch_retarget.h"
#include "knhv_native_ssp_bridge.h"

namespace knhv {
constexpr u32 kNativeFirstExitOffset = 0x1980;
constexpr u32 kNativeFirstExitBytes = 0x180;
constexpr u64 kNativeFirstExitSignature = 0x4B4E485646535431ULL;
constexpr u32 kNativeFirstExitVersion = 1;
constexpr u64 kNativeFirstExitCancel = 1ULL << 32;
constexpr u64 kNativeFirstExitRawValid = 1;
constexpr u64 kNativeFirstExitQualificationValid = 2;
constexpr u64 kNativeFirstExitCanonicalRip = 1;
constexpr u64 kNativeFirstExitCanonicalRsp = 2;
constexpr u64 kNativeFirstExitFrameBytes = 0x1180;

enum class NativeFirstExitPhase : u32 {
    Idle, Armed, Classifying, NormalForwarded, CanonicalPublished,
    LateObserved, HostReady, Failed
};

struct NativeFirstExitControl {
    static void* operator new(std::size_t, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}

    u64 signature = 0;
    u32 size = 0, version = 0;
    u64 owner = 0, idtr = 0, frame = 0, stack = 0, vmcs = 0;
    u64 sequence = 0, epoch = 0, attempt = 0, capture = 0, image = 0, cpu = 0;
    volatile u64 state = 0;
    u64 raw = 0, qualification = 0, valid = 0, first_rip = 0, normal_rip = 0;
    u64 initial_revision = 0, canonical_revision = 0, canonical_fields = 0;
    u64 baseline = 0, host_ready = 0, normal_receipt = 0, work_generation = 0;
    u64 root_cr3 = 0, root_cr4 = 0, stack_low = 0, reserved[19]{};
};

static_assert(sizeof(NativeFirstExitControl) == kNativeFirstExitBytes);
static_assert(kNativeSspBridgeOffset + sizeof(NativeSspBridgeControl) == kNativeFirstExitOffset);
static_assert(kNativeFirstExitOffset + sizeof(NativeFirstExitControl) <= kNativeHostIdtBytes);
static_assert(offsetof(NativeFirstExitControl, signature) == 0x00);
static_assert(offsetof(NativeFirstExitControl, size) == 0x08);
static_assert(offsetof(NativeFirstExitControl, version) == 0x0C);
static_assert(offsetof(NativeFirstExitControl, owner) == 0x10);
static_assert(offsetof(NativeFirstExitControl, idtr) == 0x18);
static_assert(offsetof(NativeFirstExitControl, frame) == 0x20);
static_assert(offsetof(NativeFirstExitControl, stack) == 0x28);
static_assert(offsetof(NativeFirstExitControl, vmcs) == 0x30);
static_assert(offsetof(NativeFirstExitControl, sequence) == 0x38);
static_assert(offsetof(NativeFirstExitControl, epoch) == 0x40);
static_assert(offsetof(NativeFirstExitControl, attempt) == 0x48);
static_assert(offsetof(NativeFirstExitControl, capture) == 0x50);
static_assert(offsetof(NativeFirstExitControl, image) == 0x58);
static_assert(offsetof(NativeFirstExitControl, cpu) == 0x60);
static_assert(offsetof(NativeFirstExitControl, state) == 0x68);
static_assert(offsetof(NativeFirstExitControl, raw) == 0x70);
static_assert(offsetof(NativeFirstExitControl, qualification) == 0x78);
static_assert(offsetof(NativeFirstExitControl, valid) == 0x80);
static_assert(offsetof(NativeFirstExitControl, first_rip) == 0x88);
static_assert(offsetof(NativeFirstExitControl, normal_rip) == 0x90);
static_assert(offsetof(NativeFirstExitControl, initial_revision) == 0x98);
static_assert(offsetof(NativeFirstExitControl, canonical_revision) == 0xA0);
static_assert(offsetof(NativeFirstExitControl, canonical_fields) == 0xA8);
static_assert(offsetof(NativeFirstExitControl, baseline) == 0xB0);
static_assert(offsetof(NativeFirstExitControl, host_ready) == 0xB8);
static_assert(offsetof(NativeFirstExitControl, normal_receipt) == 0xC0);
static_assert(offsetof(NativeFirstExitControl, work_generation) == 0xC8);
static_assert(offsetof(NativeFirstExitControl, root_cr3) == 0xD0);
static_assert(offsetof(NativeFirstExitControl, root_cr4) == 0xD8);
static_assert(offsetof(NativeFirstExitControl, stack_low) == 0xE0);
static_assert(offsetof(NativeFirstExitControl, reserved) == 0xE8);

struct NativeFirstExitSeed {
    u64 owner = 0, idtr = 0, frame = 0, stack = 0, vmcs = 0;
    u64 first_rip = 0, normal_rip = 0, stack_low = 0, cpu = 0;
};
struct NativeFirstExitArm {
    NativeLaunchBinding binding{};
    u64 sequence = 0, capture = 0, image = 0, baseline = 0, root_cr3 = 0, root_cr4 = 0;
};
struct NativeFirstExitCanonicalRoot {
    NativeLaunchBinding binding{};
    u64 sequence = 0, revision = 0;
    NativeLaunchField fields[kNativeLaunchRootCapacity]{};
    u32 count = 0, verified = 0;
    bool ready = false;
};

namespace native_first_exit_detail {
inline bool Canonical(u64 value) {
    constexpr u64 high = 0xFFFF800000000000ULL;
    return (value & high) == 0 || (value & high) == high;
}
inline bool Range(u64 first, u64 bytes) {
    return first != 0 && bytes != 0 && first <= ~u64{0} - (bytes - 1) && Canonical(first) &&
        Canonical(first + bytes - 1) && ((first >> 63) == ((first + bytes - 1) >> 63));
}
inline bool SeedValid(const NativeFirstExitControl& control, const NativeFirstExitSeed& seed) {
    return Range(seed.owner, sizeof(u64)) && (seed.owner & 7U) == 0 &&
        Range(seed.idtr, kNativeHostIdtBytes) && (seed.idtr & 7U) == 0 &&
        reinterpret_cast<u64>(&control) == seed.idtr + kNativeFirstExitOffset &&
        seed.stack > kNativeFirstExitFrameBytes && Range(seed.stack, 1) && (seed.stack & 15U) == 0 &&
        seed.frame == seed.stack - kNativeFirstExitFrameBytes &&
        seed.stack_low < seed.frame && Range(seed.stack_low, seed.stack - seed.stack_low) &&
        IsNativeVmcsFrame(seed.vmcs) && seed.cpu < 64 &&
        Range(seed.first_rip, 1) && Range(seed.normal_rip, 1) && seed.first_rip != seed.normal_rip;
}
inline bool StateValid(u64 state) {
    return (state & ~(kNativeFirstExitCancel | 0xFFFFFFFFULL)) == 0 &&
        static_cast<u32>(state) <= static_cast<u32>(NativeFirstExitPhase::Failed);
}
inline bool Virgin(const NativeFirstExitControl& control) {
    const auto* bytes = reinterpret_cast<const volatile u8*>(&control);
    for (std::size_t index = 0; index < sizeof(control); ++index)
        if (bytes[index] != 0) return false;
    return true;
}
inline bool ArmValid(const NativeFirstExitSeed& seed, const NativeFirstExitArm& arm) {
    const auto& binding = arm.binding;
    constexpr u64 physical = 0x000FFFFFFFFFF000ULL;
    constexpr u64 required_cr4 = (1ULL << 5) | (1ULL << 13);
    const u64 cr3_low = (arm.root_cr4 & (1ULL << 17)) != 0 ? 0xFFFULL : 0x18ULL;
    return IsNativeLaunchBindingValid(binding) && binding.owner == seed.owner && binding.vmcs == seed.vmcs &&
        binding.root_frame == seed.frame && binding.cpu == seed.cpu &&
        Range(arm.capture, sizeof(NativeLaunchAttempt)) && (arm.capture & 63U) == 0 &&
        arm.image == arm.capture + offsetof(NativeLaunchAttempt, image) &&
        (arm.image & 63U) == 0 && Range(arm.image, kNativeLaunchAttemptImageBytes) &&
        arm.baseline < kNativeLaunchMaxExitCount && (arm.root_cr3 & physical) != 0 &&
        (arm.root_cr3 & ~(physical | cr3_low)) == 0 && (arm.root_cr4 & required_cr4) == required_cr4;
}
inline bool Bound(const NativeFirstExitControl& control, const NativeFirstExitSeed& seed,
                  const NativeFirstExitArm& arm) {
    return ArmValid(seed, arm) && control.sequence == arm.sequence && control.epoch == arm.binding.epoch &&
        control.attempt == arm.binding.attempt && control.capture == arm.capture && control.image == arm.image &&
        control.initial_revision == arm.binding.epoch && control.baseline == arm.baseline &&
        control.work_generation == arm.binding.work_generation && control.root_cr3 == arm.root_cr3 &&
        control.root_cr4 == arm.root_cr4;
}
inline bool Normal(const NativeFirstExitControl& control) {
    return control.raw <= 0xFFFFFFFFULL && (control.raw & (1ULL << 31)) == 0 &&
        control.valid == kNativeFirstExitRawValid && control.qualification == 0 &&
        control.canonical_fields == (kNativeFirstExitCanonicalRip | kNativeFirstExitCanonicalRsp) &&
        control.normal_receipt == control.initial_revision && control.host_ready == 0;
}
} // namespace native_first_exit_detail

inline bool IsNativeFirstExitControlValid(const NativeFirstExitControl& control, const NativeFirstExitSeed& seed) {
    if (!native_first_exit_detail::SeedValid(control, seed) || control.signature != kNativeFirstExitSignature ||
        control.size != sizeof(control) || control.version != kNativeFirstExitVersion ||
        control.owner != seed.owner || control.idtr != seed.idtr || control.frame != seed.frame ||
        control.stack != seed.stack || control.vmcs != seed.vmcs || control.cpu != seed.cpu ||
        control.first_rip != seed.first_rip || control.normal_rip != seed.normal_rip || control.stack_low != seed.stack_low ||
        !native_first_exit_detail::StateValid(control.state)) return false;
    for (const auto value : control.reserved) if (value != 0) return false;
    return true;
}
inline bool InitializeNativeFirstExitControl(NativeFirstExitControl& control, const NativeFirstExitSeed& seed) {
    if (!native_first_exit_detail::SeedValid(control, seed) || !native_first_exit_detail::Virgin(control)) return false;
    control.size = sizeof(control);
    control.version = kNativeFirstExitVersion;
    control.owner = seed.owner;
    control.idtr = seed.idtr;
    control.frame = seed.frame;
    control.stack = seed.stack;
    control.vmcs = seed.vmcs;
    control.cpu = seed.cpu;
    control.first_rip = seed.first_rip;
    control.normal_rip = seed.normal_rip;
    control.stack_low = seed.stack_low;
    control.signature = kNativeFirstExitSignature;
    return true;
}
inline bool ArmNativeFirstExitControl(NativeFirstExitControl& control, const NativeFirstExitSeed& seed,
                                     const NativeFirstExitArm& arm) {
    if (!IsNativeFirstExitControlValid(control, seed) || !native_first_exit_detail::ArmValid(seed, arm)) return false;
    if (control.epoch == 0) {
        if (control.attempt != 0 || static_cast<u32>(control.state) != static_cast<u32>(NativeFirstExitPhase::Idle)) return false;
    } else if (control.attempt == 0 || control.initial_revision != control.epoch ||
        arm.binding.epoch <= control.epoch || arm.binding.attempt <= control.attempt) return false;
    // the caller owns a separately authorized new Begin before retiring any older transaction
    control.sequence = arm.sequence;
    control.epoch = arm.binding.epoch;
    control.attempt = arm.binding.attempt;
    control.capture = arm.capture;
    control.image = arm.image;
    control.initial_revision = arm.binding.epoch;
    control.baseline = arm.baseline;
    control.work_generation = arm.binding.work_generation;
    control.root_cr3 = arm.root_cr3;
    control.root_cr4 = arm.root_cr4;
    control.raw = 0;
    control.qualification = 0;
    control.valid = 0;
    control.canonical_revision = 0;
    control.canonical_fields = 0;
    control.host_ready = 0;
    control.normal_receipt = 0;
    control.state = static_cast<u64>(NativeFirstExitPhase::Armed);
    return true;
}
inline bool IsNativeFirstExitNormalReceipt(const NativeFirstExitControl& control, const NativeFirstExitSeed& seed,
                                         const NativeFirstExitArm& arm) {
    return IsNativeFirstExitControlValid(control, seed) && native_first_exit_detail::Bound(control, seed, arm) &&
        static_cast<u32>(control.state) == static_cast<u32>(NativeFirstExitPhase::NormalForwarded) &&
        native_first_exit_detail::Normal(control) && control.canonical_revision == 0;
}
inline bool IsNativeFirstExitCanonicalReceipt(const NativeFirstExitControl& control, const NativeFirstExitSeed& seed,
                                            const NativeFirstExitArm& arm) {
    return IsNativeFirstExitControlValid(control, seed) && native_first_exit_detail::Bound(control, seed, arm) &&
        static_cast<u32>(control.state) == static_cast<u32>(NativeFirstExitPhase::CanonicalPublished) &&
        native_first_exit_detail::Normal(control) && control.canonical_revision == control.initial_revision;
}
inline bool IsNativeFirstExitLateReceipt(const NativeFirstExitControl& control, const NativeFirstExitSeed& seed,
                                       const NativeFirstExitArm& arm) {
    return IsNativeFirstExitControlValid(control, seed) && native_first_exit_detail::Bound(control, seed, arm) &&
        static_cast<u32>(control.state) == static_cast<u32>(NativeFirstExitPhase::HostReady) &&
        (control.raw == 0x80000021ULL || control.raw == 0x80000022ULL) &&
        control.valid == (kNativeFirstExitRawValid | kNativeFirstExitQualificationValid) &&
        control.host_ready == 1 && control.canonical_fields == 0 && control.canonical_revision == 0 &&
        control.normal_receipt == 0;
}
} // namespace knhv
