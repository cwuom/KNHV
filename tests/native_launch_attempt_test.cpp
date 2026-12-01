#include "test_support.h"
#include "knhv_native_launch_attempt.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace knhv_tests {
namespace {
using namespace knhv;
struct AttemptFixture {
    NativeLaunchAttempt attempt;
    NativeLaunchAttemptSeed seed;
    AttemptFixture(u64 mode = 2) {
        seed.binding = {0xFFFF800000200000ULL, 0x2000, 0xFFFF800000300000ULL, 7, 3, 1, 4, 9};
        seed.inner_frame = 0x00007FF000010000ULL;
        seed.image = reinterpret_cast<u64>(attempt.image);
        seed.image_bytes = mode == 0 ? 512 : 0x1000;
        seed.user_mask = mode == 0 ? 0 : 7;
        seed.supervisor_mask = mode == 2 ? 0x1900 : 0;
        seed.native_user = mode == 0 ? 0 : 3;
        seed.native_supervisor = mode == 2 ? 0x900 : 0;
        seed.mode = mode;
        seed.cet_mode = 1;
        seed.expected_far_return = 0x00007FF000100000ULL;
        seed.expected_cs = 0x33; seed.expected_ss = 0x2B;
    }
    void Produce() {
        auto& capture = attempt.capture;
        capture.near_rsp = seed.inner_frame - 0x28;
        capture.far_rsp = capture.near_rsp - 0x200;
        capture.far_return = seed.expected_far_return;
        capture.cs = seed.expected_cs; capture.ss = seed.expected_ss;
        capture.rflags = 0x202;
        capture.post_rsp = capture.far_rsp + 0x10;
        capture.rbp = seed.inner_frame + 0x80;
        std::memcpy(attempt.image + kNativeLaunchAttemptXcr0Offset, &seed.native_user, sizeof(u64));
        std::memcpy(attempt.image + kNativeLaunchAttemptXssOffset, &seed.native_supervisor, sizeof(u64));
        if (seed.mode == 2) {
            const u64 format = (1ULL << 63) | seed.user_mask | seed.supervisor_mask;
            std::memcpy(attempt.image + 0x208, &format, sizeof(format));
        }
        capture.phase = static_cast<u64>(NativeLaunchAttemptPhase::Captured);
    }
};
bool Prepared(AttemptFixture& fixture) { return PrepareNativeLaunchAttempt(fixture.attempt, fixture.seed); }

void CheckPrepare(TestState& state) {
    for (const u64 mode : {0ULL, 1ULL, 2ULL}) {
        AttemptFixture fixture(mode);
        std::fill(std::begin(fixture.attempt.image), std::end(fixture.attempt.image), u8{0xA5});
        Check(state, "each supported mode prepares a separate aligned native image", Prepared(fixture));
        const auto& capture = fixture.attempt.capture;
        Check(state, "preparation binds identities formats and the real owned image without claiming capture",
            capture.phase == 1 && capture.owner == fixture.seed.binding.owner && capture.vmcs == fixture.seed.binding.vmcs &&
            capture.epoch == 7 && capture.attempt == 3 && capture.image == reinterpret_cast<u64>(fixture.attempt.image) &&
            capture.image_bytes == fixture.seed.image_bytes && capture.mode == mode && capture.xsaves == (mode == 2 ? 1U : 0U) &&
            fixture.attempt.binding.work_generation == 9 && fixture.attempt.root_sequence == 0 &&
            capture.far_rsp == 0 && capture.rflags == 0 && capture.early_flags == 0 &&
            !IsNativeLaunchAttemptCaptured(fixture.attempt, fixture.seed));
        Check(state, "preparation clears the complete independent buffer including selector slots",
            std::all_of(std::begin(fixture.attempt.image), std::end(fixture.attempt.image), [](u8 value) { return value == 0; }));
        Check(state, "repeating preparation cannot overwrite an outstanding attempt", !Prepared(fixture));
        fixture.Produce();
        Check(state, "the captured far frame and actual image selector slots authorize this exact attempt",
            IsNativeLaunchAttemptCaptured(fixture.attempt, fixture.seed));
        Check(state, "captured attempts cannot be reset by another prepare", !Prepared(fixture));
    }
    for (const u64 bytes : {576ULL, 577ULL, 0x1000ULL}) {
        AttemptFixture fixture(1); fixture.seed.image_bytes = bytes;
        Check(state, "extended images accept bounded actual plan sizes rather than the full container size", Prepared(fixture));
    }
    for (const u64 cet : {0ULL, 1ULL}) {
        AttemptFixture fixture(0); fixture.seed.cet_mode = cet;
        Check(state, "latent preservation does not pretend to sample an inactive shadow stack", Prepared(fixture));
    }
}

void CheckInvalidSeeds(TestState& state) {
    for (u32 field = 0; field < 29; ++field) {
        AttemptFixture fixture;
        auto& seed = fixture.seed;
        if (field == 0) seed.binding.owner = 0;
        if (field == 1) seed.binding.vmcs++;
        if (field == 2) seed.binding.root_frame++;
        if (field == 3) seed.binding.epoch = 0;
        if (field == 4) seed.binding.attempt = 0;
        if (field == 5) seed.binding.cpu = seed.binding.cpu_count;
        if (field == 6) seed.binding.cpu_count = 65;
        if (field == 7) seed.binding.work_generation = 0;
        if (field == 8) seed.inner_frame++;
        if (field == 9) seed.inner_frame = 0x220;
        if (field == 10) seed.inner_frame = ~u64{0} - 0xF;
        if (field == 11) seed.inner_frame = 0x0000800000000000ULL;
        if (field == 12) seed.image++;
        if (field == 13) seed.image += 64;
        if (field == 14) seed.image = ~u64{0} - 0x3F;
        if (field == 15) seed.image_bytes = 0x1001;
        if (field == 16) seed.image_bytes = 511;
        if (field == 17) seed.image_bytes = 575;
        if (field == 18) seed.mode = 3;
        if (field == 19) seed.cet_mode = 2;
        if (field == 20) seed.user_mask |= 1ULL << 63;
        if (field == 21) seed.supervisor_mask |= 1ULL << 63;
        if (field == 22) seed.user_mask |= seed.supervisor_mask;
        if (field == 23) seed.native_user = 2;
        if (field == 24) seed.native_user |= 8;
        if (field == 25) seed.native_supervisor |= 0x2000;
        if (field == 26) seed.expected_far_return = 0x0000800000000000ULL;
        if (field == 27) seed.expected_cs = 0;
        if (field == 28) seed.expected_ss = 0x28;
        std::fill(std::begin(fixture.attempt.image), std::end(fixture.attempt.image), u8{0x5A});
        Check(state, "invalid identity geometry modes or selectors cannot prepare an attempt",
            !Prepared(fixture) && fixture.attempt.capture.phase == 0 && fixture.attempt.capture.owner == 0 &&
            std::all_of(std::begin(fixture.attempt.image), std::end(fixture.attempt.image), [](u8 value) { return value == 0x5A; }));
    }
    for (u32 field = 0; field < 5; ++field) {
        AttemptFixture fixture(0);
        if (field == 0) fixture.seed.image_bytes = 576;
        if (field == 1) fixture.seed.user_mask = 1;
        if (field == 2) fixture.seed.supervisor_mask = 0x100;
        if (field == 3) fixture.seed.native_user = 1;
        if (field == 4) fixture.seed.native_supervisor = 0x100;
        Check(state, "FXSAVE cannot carry extended masks or fabricated native selectors", !Prepared(fixture));
    }
    for (u32 field = 0; field < 2; ++field) {
        AttemptFixture fixture(1);
        if (field == 0) fixture.seed.supervisor_mask = 0x100;
        if (field == 1) fixture.seed.native_supervisor = 0x100;
        Check(state, "XSAVE cannot claim a supervisor image or nonzero saved XSS", !Prepared(fixture));
    }
    for (const u32 bits : {0U, 47U, 49U, 64U}) {
        AttemptFixture fixture; fixture.seed.linear_bits = bits;
        Check(state, "canonicality uses only supported virtual-address widths", !Prepared(fixture));
    }
    AttemptFixture wider; wider.seed.linear_bits = 57;
    Check(state, "57-bit numerical address validation is independent of the kernel access policy", Prepared(wider));
}

void CheckCaptureBinding(TestState& state) {
    for (u32 field = 0; field < 10; ++field) {
        AttemptFixture fixture;
        (void)Prepared(fixture); fixture.Produce();
        auto expected = fixture.seed;
        if (field == 0) expected.binding.owner += 8;
        if (field == 1) expected.binding.vmcs += 0x1000;
        if (field == 2) expected.binding.root_frame += 0x100;
        if (field == 3) expected.binding.epoch++;
        if (field == 4) expected.binding.attempt++;
        if (field == 5) expected.binding.cpu++;
        if (field == 6) expected.binding.cpu_count++;
        if (field == 7) expected.binding.work_generation++;
        if (field == 8) expected.root_sequence++;
        if (field == 9) expected.inner_frame += 0x10;
        Check(state, "capture cannot be replayed under a foreign binding sequence or inner frame",
            !IsNativeLaunchAttemptCaptured(fixture.attempt, expected));
    }
    for (u32 field = 0; field < 21; ++field) {
        AttemptFixture fixture;
        (void)Prepared(fixture); fixture.Produce();
        auto& capture = fixture.attempt.capture;
        if (field == 0) capture.owner += 8;
        if (field == 1) capture.vmcs += 0x1000;
        if (field == 2) capture.epoch++;
        if (field == 3) capture.attempt++;
        if (field == 4) capture.near_rsp += 8;
        if (field == 5) capture.far_rsp += 8;
        if (field == 6) capture.far_return++;
        if (field == 7) capture.cs ^= 8;
        if (field == 8) capture.ss ^= 8;
        if (field == 9) capture.post_rsp += 8;
        if (field == 10) capture.rbp += 8;
        if (field == 11) capture.rflags &= ~2ULL;
        if (field == 12) capture.rflags |= 1ULL << 17;
        if (field == 13) capture.mode = 1;
        if (field == 14) capture.xsaves = 0;
        if (field == 15) capture.image += 64;
        if (field == 16) capture.image_bytes--;
        if (field == 17) capture.native_user ^= 4;
        if (field == 18) capture.native_supervisor ^= 0x100;
        if (field == 19) capture.cet_mode = 0;
        if (field == 20) capture.early_flags = 1;
        Check(state, "a captured token requires its actual far frame image format and zero early-failure flags",
            !IsNativeLaunchAttemptCaptured(fixture.attempt, fixture.seed));
    }
    for (const u64 phase : {0ULL, 1ULL, 3ULL, 4ULL, 5ULL, ~u64{0}}) {
        AttemptFixture fixture;
        (void)Prepared(fixture); fixture.Produce(); fixture.attempt.capture.phase = phase;
        Check(state, "stale or noncaptured phases cannot authorize the first normal exit",
            !IsNativeLaunchAttemptCaptured(fixture.attempt, fixture.seed));
    }
    for (const u64 offset : {kNativeLaunchAttemptXcr0Offset, kNativeLaunchAttemptXssOffset}) {
        AttemptFixture fixture;
        (void)Prepared(fixture); fixture.Produce(); fixture.attempt.image[offset] ^= 1;
        Check(state, "the saved image selectors must independently match the actual capture prefix and seed",
            !IsNativeLaunchAttemptCaptured(fixture.attempt, fixture.seed));
    }
    AttemptFixture missing;
    (void)Prepared(missing); missing.Produce();
    std::memset(missing.attempt.image + kNativeLaunchAttemptXcr0Offset, 0, 16);
    Check(state, "an untouched selector area cannot masquerade as the original XSAVE snapshot",
        !IsNativeLaunchAttemptCaptured(missing.attempt, missing.seed));
}

void CheckEarlyFailure(TestState& state) {
    for (const u64 flags : {1ULL, 0x40ULL}) {
        AttemptFixture fixture;
        (void)Prepared(fixture); fixture.Produce();
        fixture.attempt.capture.phase = 3; fixture.attempt.capture.early_flags = flags;
        Check(state, "only real CF or ZF failure tokens close an early VMfail capture",
            IsNativeLaunchAttemptEarlyFlags(flags) && IsNativeLaunchAttemptEarlyFailure(fixture.attempt, fixture.seed) &&
            !IsNativeLaunchAttemptCaptured(fixture.attempt, fixture.seed));
    }
    for (const u64 flags : {0ULL, 2ULL, 0x41ULL, 0x42ULL, 0x80ULL, ~u64{0}}) {
        AttemptFixture fixture;
        (void)Prepared(fixture); fixture.Produce();
        fixture.attempt.capture.phase = 3; fixture.attempt.capture.early_flags = flags;
        Check(state, "zero contradictory or unrelated flags never become an early failure receipt",
            !IsNativeLaunchAttemptEarlyFlags(flags) && !IsNativeLaunchAttemptEarlyFailure(fixture.attempt, fixture.seed));
    }
    AttemptFixture rejected;
    (void)Prepared(rejected); rejected.Produce(); rejected.attempt.capture.phase = 4;
    rejected.attempt.capture.early_flags = 1;
    Check(state, "rejected capture cannot borrow a valid VMfail status",
        !IsNativeLaunchAttemptEarlyFailure(rejected.attempt, rejected.seed));
}
void CheckImageFormat(TestState& state) {
    for (const u64 mode : {1ULL, 2ULL}) {
        for (const u64 live : {0ULL, 4ULL, 0x1000ULL}) {
            AttemptFixture fixture(mode);
            if (mode == 1 && live == 0x1000) continue;
            (void)Prepared(fixture); fixture.Produce();
            std::memcpy(fixture.attempt.image + 0x200, &live, sizeof(live));
            Check(state, "XSTATE_BV may describe requested components outside native H and Hss",
                IsNativeLaunchAttemptCaptured(fixture.attempt, fixture.seed));
        }
        for (u32 field = 0; field < 4; ++field) {
            AttemptFixture fixture(mode);
            (void)Prepared(fixture); fixture.Produce();
            u64 invalid = 1ULL << 62;
            if (field == 0) std::memcpy(fixture.attempt.image + 0x200, &invalid, sizeof(invalid));
            if (field == 1) fixture.attempt.image[0x208] ^= 1;
            if (field == 2) fixture.attempt.image[0x210] = 1;
            if (field == 3) fixture.attempt.image[0x23F] = 1;
            Check(state, "wrong XCOMP out-of-request state and reserved header bytes cannot authorize a capture",
                !IsNativeLaunchAttemptCaptured(fixture.attempt, fixture.seed));
        }
    }
    AttemptFixture legacy(0);
    (void)Prepared(legacy); legacy.Produce();
    legacy.attempt.image[0x208] = 1;
    Check(state, "FXSAVE does not acquire a fictitious XSAVE header contract",
        IsNativeLaunchAttemptCaptured(legacy.attempt, legacy.seed));
}
}
void RunNativeLaunchAttemptContract(TestState& state) {
    CheckPrepare(state);
    CheckInvalidSeeds(state);
    CheckCaptureBinding(state);
    CheckEarlyFailure(state);
    CheckImageFormat(state);
}
}  // namespace knhv_tests
