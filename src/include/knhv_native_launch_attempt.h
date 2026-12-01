#pragma once

#include <cstddef>
#include <cstring>
#include "knhv_native_launch_commit.h"

namespace knhv {
constexpr u64 kNativeLaunchAttemptImageBytes = 0x1180;
constexpr u64 kNativeLaunchAttemptXcr0Offset = 0x1108;
constexpr u64 kNativeLaunchAttemptXssOffset = 0x1110;
enum class NativeLaunchAttemptPhase : u64 { Empty, Prepared, Captured, EarlyFailure, Rejected };
enum class NativeLaunchAttemptMode : u64 { Fxsave, Xsave, Xsaves };
enum class NativeLaunchAttemptCetMode : u64 { NoCet, PreserveLatent };

struct NativeLaunchAttemptCapture {
    u64 phase = 0, owner = 0, vmcs = 0, epoch = 0, attempt = 0;
    u64 inner_frame = 0, image = 0, image_bytes = 0, user_mask = 0, supervisor_mask = 0;
    u64 native_user = 0, native_supervisor = 0, mode = 0, cet_mode = 0, expected_far_return = 0;
    u64 near_rsp = 0, far_rsp = 0, far_return = 0, cs = 0, rflags = 0;
    u64 post_rsp = 0, ss = 0, rbp = 0, early_flags = 0, xsaves = 0;
};
static_assert(sizeof(NativeLaunchAttemptCapture) == 0xC8);
static_assert(offsetof(NativeLaunchAttemptCapture, image) == 0x30);
static_assert(offsetof(NativeLaunchAttemptCapture, native_user) == 0x50);
static_assert(offsetof(NativeLaunchAttemptCapture, near_rsp) == 0x78);
static_assert(offsetof(NativeLaunchAttemptCapture, rbp) == 0xB0);
static_assert(offsetof(NativeLaunchAttemptCapture, xsaves) == 0xC0);

struct NativeLaunchAttempt {
    NativeLaunchAttemptCapture capture{};
    NativeLaunchBinding binding{};
    u64 root_sequence = 0, expected_cs = 0, expected_ss = 0;
    u64 recovery_control = 0;
    u8 image_padding[0x20]{};
    alignas(64) u8 image[kNativeLaunchAttemptImageBytes]{};
};
static_assert(alignof(NativeLaunchAttempt) == 64);
static_assert(offsetof(NativeLaunchAttempt, recovery_control) == 0x118);
static_assert(offsetof(NativeLaunchAttempt, image) == 0x140);
static_assert(sizeof(NativeLaunchAttempt) == 0x12C0);

struct NativeLaunchAttemptSeed {
    NativeLaunchBinding binding{};
    u64 root_sequence = 0, inner_frame = 0, image = 0, image_bytes = 0;
    u64 user_mask = 0, supervisor_mask = 0, native_user = 0, native_supervisor = 0;
    u64 mode = 0, cet_mode = 0, expected_far_return = 0, expected_cs = 0, expected_ss = 0;
    u32 linear_bits = 48;
};
namespace native_launch_attempt_detail {
inline bool Canonical(u64 value, u32 bits) {
    if (bits != 48 && bits != 57) return false;
    const u64 high = ~u64{0} << (bits - 1);
    return (value & high) == 0 || (value & high) == high;
}
inline bool Range(u64 first, u64 bytes, u32 bits) {
    return bytes != 0 && first <= ~u64{0} - (bytes - 1) && Canonical(first, bits) &&
        Canonical(first + bytes - 1, bits) && ((first >> 63) == ((first + bytes - 1) >> 63));
}
inline bool SameBinding(const NativeLaunchBinding& a, const NativeLaunchBinding& b) {
    return a.owner == b.owner && a.vmcs == b.vmcs && a.root_frame == b.root_frame && a.epoch == b.epoch &&
        a.attempt == b.attempt && a.cpu == b.cpu && a.cpu_count == b.cpu_count && a.work_generation == b.work_generation;
}
inline bool Flags(u64 flags) {
    return (flags & 2U) != 0 && (flags & ~0x3F7FD7ULL) == 0 && (flags & ((1U << 17) | (3U << 19))) == 0;
}
inline bool SeedValid(const NativeLaunchAttempt& attempt, const NativeLaunchAttemptSeed& seed) {
    if (!IsNativeLaunchBindingValid(seed.binding) || !Canonical(seed.binding.owner, seed.linear_bits) ||
        !Canonical(seed.binding.root_frame, seed.linear_bits) || (seed.inner_frame & 15U) != 0 ||
        seed.inner_frame < 0x228 || !Range(seed.inner_frame - 0x228, 0x3B0, seed.linear_bits) ||
        seed.image != reinterpret_cast<u64>(attempt.image) || (seed.image & 63U) != 0 ||
        !Range(seed.image, kNativeLaunchAttemptImageBytes, seed.linear_bits) ||
        seed.image_bytes < 512 || seed.image_bytes > 0x1000 || seed.mode > 2 || seed.cet_mode > 1 ||
        seed.expected_far_return == 0 || !Canonical(seed.expected_far_return, seed.linear_bits) ||
        seed.expected_cs > 0xFFFF || (seed.expected_cs & 0xFFF8U) == 0 || seed.expected_ss > 0xFFFF ||
        (seed.expected_cs & 3U) != (seed.expected_ss & 3U)) return false;
    if (seed.mode == 0) return seed.image_bytes == 512 && seed.user_mask == 0 && seed.supervisor_mask == 0 &&
        seed.native_user == 0 && seed.native_supervisor == 0;
    if (seed.image_bytes < 576 || (seed.native_user & 1U) == 0 ||
        ((seed.user_mask | seed.supervisor_mask) & (1ULL << 63)) != 0 ||
        (seed.user_mask & seed.supervisor_mask) != 0 || (seed.supervisor_mask & 3U) != 0 ||
        (seed.native_user & ~seed.user_mask) != 0 || (seed.native_supervisor & ~seed.supervisor_mask) != 0) return false;
    return seed.mode == 2 || (seed.supervisor_mask == 0 && seed.native_supervisor == 0);
}
inline u64 ImageWord(const NativeLaunchAttempt& attempt, u64 offset) {
    u64 value = 0;
    std::memcpy(&value, attempt.image + offset, sizeof(value));
    return value;
}
inline bool ImageValid(const NativeLaunchAttempt& attempt, const NativeLaunchAttemptSeed& seed) {
    if (ImageWord(attempt, kNativeLaunchAttemptXcr0Offset) != seed.native_user ||
        ImageWord(attempt, kNativeLaunchAttemptXssOffset) != seed.native_supervisor) return false;
    if (seed.mode == 0) return true;
    const u64 mask = seed.user_mask | seed.supervisor_mask;
    if ((ImageWord(attempt, 0x200) & ~mask) != 0 ||
        ImageWord(attempt, 0x208) != (seed.mode == 2 ? (1ULL << 63) | mask : 0)) return false;
    for (u32 offset = 0x210; offset < 0x240; ++offset) if (attempt.image[offset] != 0) return false;
    return true;
}
inline bool CaptureValid(const NativeLaunchAttempt& attempt, const NativeLaunchAttemptSeed& seed) {
    const auto& capture = attempt.capture;
    return SeedValid(attempt, seed) && SameBinding(attempt.binding, seed.binding) &&
        attempt.root_sequence == seed.root_sequence && attempt.expected_cs == seed.expected_cs &&
        attempt.expected_ss == seed.expected_ss && capture.owner == seed.binding.owner && capture.vmcs == seed.binding.vmcs &&
        capture.epoch == seed.binding.epoch && capture.attempt == seed.binding.attempt &&
        capture.inner_frame == seed.inner_frame && capture.image == seed.image && capture.image_bytes == seed.image_bytes &&
        capture.user_mask == seed.user_mask && capture.supervisor_mask == seed.supervisor_mask &&
        capture.native_user == seed.native_user && capture.native_supervisor == seed.native_supervisor &&
        capture.mode == seed.mode && capture.cet_mode == seed.cet_mode && capture.xsaves == (seed.mode == 2 ? 1U : 0U) &&
        capture.expected_far_return == seed.expected_far_return && capture.near_rsp == seed.inner_frame - 0x28 &&
        capture.far_rsp == seed.inner_frame - 0x228 && capture.post_rsp == seed.inner_frame - 0x218 &&
        capture.far_return == seed.expected_far_return && capture.cs == seed.expected_cs && capture.ss == seed.expected_ss &&
        capture.rbp == seed.inner_frame + 0x80 && Flags(capture.rflags) && ImageValid(attempt, seed);
}
}
inline bool PrepareNativeLaunchAttempt(NativeLaunchAttempt& attempt, const NativeLaunchAttemptSeed& seed) {
    if (attempt.capture.phase != 0 || !native_launch_attempt_detail::SeedValid(attempt, seed)) return false;
    attempt.capture = {};
    attempt.binding = seed.binding;
    attempt.root_sequence = seed.root_sequence;
    attempt.expected_cs = seed.expected_cs; attempt.expected_ss = seed.expected_ss;
    std::memset(attempt.image, 0, sizeof(attempt.image));
    auto& capture = attempt.capture;
    capture.owner = seed.binding.owner; capture.vmcs = seed.binding.vmcs;
    capture.epoch = seed.binding.epoch; capture.attempt = seed.binding.attempt;
    capture.inner_frame = seed.inner_frame; capture.image = seed.image; capture.image_bytes = seed.image_bytes;
    capture.user_mask = seed.user_mask; capture.supervisor_mask = seed.supervisor_mask;
    capture.native_user = seed.native_user; capture.native_supervisor = seed.native_supervisor;
    capture.mode = seed.mode; capture.cet_mode = seed.cet_mode; capture.expected_far_return = seed.expected_far_return;
    capture.xsaves = seed.mode == 2 ? 1 : 0;
    capture.phase = static_cast<u64>(NativeLaunchAttemptPhase::Prepared);
    return true;
}
inline bool IsNativeLaunchAttemptCaptured(const NativeLaunchAttempt& attempt, const NativeLaunchAttemptSeed& seed) {
    return attempt.capture.phase == static_cast<u64>(NativeLaunchAttemptPhase::Captured) &&
        attempt.capture.early_flags == 0 && native_launch_attempt_detail::CaptureValid(attempt, seed);
}
inline bool IsNativeLaunchAttemptEarlyFlags(u64 flags) { return flags == 1 || flags == 0x40; }
inline bool IsNativeLaunchAttemptEarlyFailure(const NativeLaunchAttempt& attempt, const NativeLaunchAttemptSeed& seed) {
    return attempt.capture.phase == static_cast<u64>(NativeLaunchAttemptPhase::EarlyFailure) &&
        IsNativeLaunchAttemptEarlyFlags(attempt.capture.early_flags) && native_launch_attempt_detail::CaptureValid(attempt, seed);
}
}  // namespace knhv
