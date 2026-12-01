#include "test_support.h"
#include "knhv_native_first_exit.h"

#include <array>
#include <cstring>

namespace knhv_tests {
namespace {
using namespace knhv;
struct FirstExitFixture {
    alignas(16) u8 idt[kNativeHostIdtBytes]{};
    NativeFirstExitControl& control;
    NativeFirstExitSeed seed;
    NativeFirstExitArm arm;
    FirstExitFixture() : control(*new (idt + kNativeFirstExitOffset) NativeFirstExitControl{}) {
        seed = {0xFFFF800000200000ULL, reinterpret_cast<u64>(idt),
            0xFFFF800000406E80ULL, 0xFFFF800000408000ULL, 0x2000,
            0xFFFF800000100000ULL, 0xFFFF800000101000ULL, 0xFFFF800000400000ULL, 1};
        arm.binding = {seed.owner, seed.vmcs, seed.frame, 7, 3, 1, 4, 9};
        arm.capture = 0xFFFF800000500000ULL;
        arm.image = arm.capture + offsetof(NativeLaunchAttempt, image);
        arm.root_cr3 = 0x6000;
        arm.root_cr4 = (1U << 5) | (1U << 13);
    }
    bool Initialize() { return InitializeNativeFirstExitControl(control, seed); }
    bool Arm() { return ArmNativeFirstExitControl(control, seed, arm); }
    bool Start() { return Initialize() && Arm(); }
    void Normal(bool published = false, bool cancelled = false) {
        control.raw = 10;
        control.valid = kNativeFirstExitRawValid;
        control.normal_receipt = arm.binding.epoch;
        control.canonical_fields = kNativeFirstExitCanonicalRip | kNativeFirstExitCanonicalRsp;
        control.canonical_revision = published ? arm.binding.epoch : 0;
        control.state = static_cast<u64>(published ? NativeFirstExitPhase::CanonicalPublished :
            NativeFirstExitPhase::NormalForwarded) | (cancelled ? kNativeFirstExitCancel : 0);
    }
};
using Bytes = std::array<u8, sizeof(NativeFirstExitControl)>;
Bytes Snapshot(const NativeFirstExitControl& control) {
    Bytes bytes{};
    std::memcpy(bytes.data(), &control, bytes.size());
    return bytes;
}
bool Unchanged(const NativeFirstExitControl& control, const Bytes& before) {
    return std::memcmp(&control, before.data(), before.size()) == 0;
}

void CheckPreparation(TestState& state) {
    FirstExitFixture fixture;
    Check(state, "new first-exit controls initialize at their exact registered IDT offset", fixture.Initialize());
    auto& control = fixture.control;
    Check(state, "initialization identifies an idle prefix without inventing capture or receipts",
        control.signature == kNativeFirstExitSignature && control.size == 0x180 && control.version == 1 &&
        control.owner == fixture.seed.owner && control.idtr == fixture.seed.idtr &&
        control.frame == fixture.seed.frame && control.stack == fixture.seed.stack &&
        control.vmcs == fixture.seed.vmcs && control.first_rip == fixture.seed.first_rip &&
        control.normal_rip == fixture.seed.normal_rip && control.stack_low == fixture.seed.stack_low &&
        control.cpu == 1 && control.state == 0 && control.capture == 0 && control.image == 0 &&
        control.epoch == 0 && control.attempt == 0 && control.normal_receipt == 0 &&
        IsNativeFirstExitControlValid(control, fixture.seed));
    const auto initialized = Snapshot(control);
    Check(state, "initialization cannot reset an existing registered control",
        !fixture.Initialize() && Unchanged(control, initialized));
    Check(state, "a new launch binding arms the real first-exit prefix", fixture.Arm());
    Check(state, "arming records root identity and revision without claiming hardware exit",
        control.state == 1 && control.sequence == 0 && control.epoch == 7 && control.attempt == 3 &&
        control.capture == fixture.arm.capture && control.image == fixture.arm.image &&
        control.initial_revision == 7 && control.canonical_revision == 0 && control.canonical_fields == 0 &&
        control.normal_receipt == 0 && control.raw == 0 && control.qualification == 0 && control.valid == 0 &&
        control.host_ready == 0 && control.work_generation == 9 && control.root_cr3 == 0x6000 &&
        control.root_cr4 == fixture.arm.root_cr4 && !IsNativeFirstExitNormalReceipt(control, fixture.seed, fixture.arm) &&
        !IsNativeFirstExitCanonicalReceipt(control, fixture.seed, fixture.arm));
    const auto armed = Snapshot(control);
    Check(state, "repeated arming cannot erase a live or completed attempt",
        !fixture.Arm() && Unchanged(control, armed));
    fixture.Normal();
    Check(state, "ASM forwarding is a normal receipt before canonical C++ publication",
        IsNativeFirstExitNormalReceipt(control, fixture.seed, fixture.arm) &&
        !IsNativeFirstExitCanonicalReceipt(control, fixture.seed, fixture.arm));
    fixture.Normal(true);
    Check(state, "the independently published canonical prefix authorizes this exact revision",
        IsNativeFirstExitCanonicalReceipt(control, fixture.seed, fixture.arm) &&
        !IsNativeFirstExitNormalReceipt(control, fixture.seed, fixture.arm));
    fixture.Normal(true, true);
    Check(state, "canonical publication retains an already latched NMI cancellation",
        IsNativeFirstExitCanonicalReceipt(control, fixture.seed, fixture.arm) && control.state == (4 | kNativeFirstExitCancel));
    fixture.Normal(false, true);
    Check(state, "normal forwarding does not consume or reject a sticky cancellation",
        IsNativeFirstExitNormalReceipt(control, fixture.seed, fixture.arm) && control.state == (3 | kNativeFirstExitCancel));
    for (const u64 raw : {0ULL, 10ULL, 0x0800000AULL, 0x40000000ULL}) {
        fixture.Normal(true); control.raw = raw;
        Check(state, "normal receipt preserves raw reason flags without requiring the first exit to be CPUID",
            IsNativeFirstExitCanonicalReceipt(control, fixture.seed, fixture.arm));
    }
    const auto receipt = Snapshot(control);
    static_cast<void>(IsNativeFirstExitCanonicalReceipt(control, fixture.seed, fixture.arm));
    Check(state, "receipt queries have no state or receipt side effects", Unchanged(control, receipt));
    NativeFirstExitCanonicalRoot root{};
    Check(state, "the separate canonical root starts without a fabricated readback receipt",
        root.count == 0 && root.verified == 0 && !root.ready && root.binding.epoch == 0 && root.revision == 0);
}

void CheckInvalidSeeds(TestState& state) {
    for (u32 index = 0; index < 25; ++index) {
        FirstExitFixture fixture;
        auto& seed = fixture.seed;
        switch (index) {
        case 0: seed.owner = 0; break;
        case 1: ++seed.owner; break;
        case 2: seed.owner = 0x0000800000000000ULL; break;
        case 3: seed.idtr = 0; break;
        case 4: ++seed.idtr; break;
        case 5: seed.idtr += 8; break;
        case 6: seed.idtr = ~u64{0} - kNativeFirstExitOffset + 1; break;
        case 7: seed.frame = 0; break;
        case 8: seed.frame += 8; break;
        case 9: seed.frame -= 16; break;
        case 10: seed.stack = 0; break;
        case 11: seed.stack += 8; break;
        case 12: seed.stack = 0x1180; seed.frame = 0; break;
        case 13: seed.vmcs = 0; break;
        case 14: ++seed.vmcs; break;
        case 15: seed.vmcs = 1ULL << 52; break;
        case 16: seed.cpu = 64; break;
        case 17: seed.first_rip = 0; break;
        case 18: seed.normal_rip = 0; break;
        case 19: seed.normal_rip = seed.first_rip; break;
        case 20: seed.first_rip = 0x0000800000000000ULL; break;
        case 21: seed.stack_low = 0; break;
        case 22: seed.stack_low = seed.frame; break;
        case 23: seed.stack_low = seed.stack + 16; break;
        case 24:
            seed.stack = 0x0000800000000000ULL;
            seed.frame = seed.stack - kNativeFirstExitFrameBytes;
            seed.stack_low = seed.stack - 0x8000;
            break;
        }
        const auto before = Snapshot(fixture.control);
        Check(state, "invalid identity address or frame seed cannot initialize or mutate the control",
            !fixture.Initialize() && Unchanged(fixture.control, before));
    }
    for (std::size_t index = 0; index < sizeof(NativeFirstExitControl); ++index) {
        FirstExitFixture fixture;
        reinterpret_cast<volatile u8*>(&fixture.control)[index] = 1;
        const auto before = Snapshot(fixture.control);
        Check(state, "initialization never overwrites any nonvirgin byte",
            !fixture.Initialize() && Unchanged(fixture.control, before));
    }
    for (const u64 cpu : {0ULL, 63ULL}) {
        FirstExitFixture fixture; fixture.seed.cpu = cpu;
        Check(state, "the full 64-CPU identity domain remains available", fixture.Initialize());
        fixture.arm.binding.cpu = static_cast<u32>(cpu); fixture.arm.binding.cpu_count = 64;
        Check(state, "boundary CPU identities also arm and authorize their own receipts", fixture.Arm());
        fixture.Normal(true);
        Check(state, "CPU 63 is not truncated to a smaller topology mask",
            IsNativeFirstExitCanonicalReceipt(fixture.control, fixture.seed, fixture.arm));
    }
    FirstExitFixture idle;
    static_cast<void>(idle.Initialize());
    idle.control.capture = ~u64{0}; idle.control.image = ~u64{0};
    Check(state, "an idle fixed header does not grant transaction authority or inspect inactive capture addresses",
        IsNativeFirstExitControlValid(idle.control, idle.seed) &&
        !IsNativeFirstExitCanonicalReceipt(idle.control, idle.seed, idle.arm));
}

void CheckInvalidArms(TestState& state) {
    for (u32 index = 0; index < 26; ++index) {
        FirstExitFixture fixture;
        static_cast<void>(fixture.Initialize());
        auto& arm = fixture.arm;
        switch (index) {
        case 0: arm.binding.owner = 0; break;
        case 1: arm.binding.owner += 8; break;
        case 2: arm.binding.vmcs += 0x1000; break;
        case 3: arm.binding.root_frame -= 16; break;
        case 4: arm.binding.epoch = 0; break;
        case 5: arm.binding.attempt = 0; break;
        case 6: arm.binding.cpu = 0; break;
        case 7: arm.binding.cpu_count = 0; break;
        case 8: arm.binding.cpu_count = 65; break;
        case 9: arm.binding.cpu_count = arm.binding.cpu; break;
        case 10: arm.binding.work_generation = 0; break;
        case 11: arm.capture = 0; break;
        case 12: ++arm.capture; break;
        case 13: arm.capture = 0x0000800000000000ULL; break;
        case 14: arm.image = 0; break;
        case 15: ++arm.image; break;
        case 16: arm.image += 64; break;
        case 17: arm.capture = ~u64{0} - 0x13F; arm.image = 0; break;
        case 18: arm.capture = 0x00007FFFFFFFFE80ULL; arm.image = arm.capture + 0x140; break;
        case 19: arm.baseline = kNativeLaunchMaxExitCount; break;
        case 20: arm.baseline = ~u64{0}; break;
        case 21: arm.root_cr3 = 0; break;
        case 22: arm.root_cr3 = 1ULL << 52; break;
        case 23: arm.root_cr3 |= 1; break;
        case 24: arm.root_cr4 &= ~(1ULL << 5); break;
        case 25: arm.root_cr4 &= ~(1ULL << 13); break;
        }
        const auto before = Snapshot(fixture.control);
        Check(state, "invalid launch bindings image addresses or root selectors cannot arm or mutate",
            !fixture.Arm() && Unchanged(fixture.control, before));
    }
    FirstExitFixture fixture;
    const auto virgin = Snapshot(fixture.control);
    Check(state, "arming cannot manufacture registration", !fixture.Arm() && Unchanged(fixture.control, virgin));
    static_cast<void>(fixture.Initialize());
    fixture.arm.sequence = ~u64{0}; fixture.arm.baseline = kNativeLaunchMaxExitCount - 1;
    fixture.arm.root_cr4 |= 1ULL << 17; fixture.arm.root_cr3 |= 0xFFF;
    Check(state, "sequence zero is not a freshness counter and PCID follows the prepared root CR4",
        fixture.Arm() && fixture.control.sequence == ~u64{0} && fixture.control.root_cr3 == 0x6FFF);
}

void CheckBindingAndReceiptFailures(TestState& state) {
    for (const bool published : {false, true}) {
        for (u32 index = 0; index < 41; ++index) {
            FirstExitFixture fixture;
            static_cast<void>(fixture.Start()); fixture.Normal(published);
            auto& control = fixture.control;
            switch (index) {
            case 0: ++control.signature; break;
            case 1: --control.size; break;
            case 2: ++control.version; break;
            case 3: control.owner += 8; break;
            case 4: control.idtr += 8; break;
            case 5: control.frame -= 16; break;
            case 6: control.stack += 16; break;
            case 7: control.vmcs += 0x1000; break;
            case 8: ++control.sequence; break;
            case 9: ++control.epoch; break;
            case 10: ++control.attempt; break;
            case 11: control.capture += 64; break;
            case 12: control.image += 64; break;
            case 13: ++control.cpu; break;
            case 14: control.state = 8; break;
            case 15: control.state |= 1ULL << 33; break;
            case 16: control.state |= 1ULL << 63; break;
            case 17: control.raw = 1ULL << 32; break;
            case 18: control.raw = (1ULL << 31) | 33; break;
            case 19: control.raw = (1ULL << 31) | 34; break;
            case 20: control.qualification = 1; break;
            case 21: control.valid = 0; break;
            case 22: control.valid = 3; break;
            case 23: control.valid = 5; break;
            case 24: ++control.first_rip; break;
            case 25: ++control.normal_rip; break;
            case 26: ++control.initial_revision; break;
            case 27: control.canonical_revision = published ? 0 : control.epoch; break;
            case 28: control.canonical_fields = 1; break;
            case 29: control.canonical_fields = 2; break;
            case 30: control.canonical_fields = 7; break;
            case 31: ++control.baseline; break;
            case 32: control.host_ready = 1; break;
            case 33: control.normal_receipt = 0; break;
            case 34: ++control.normal_receipt; break;
            case 35: ++control.work_generation; break;
            case 36: control.root_cr3 += 0x1000; break;
            case 37: control.root_cr4 ^= 1ULL << 18; break;
            case 38: ++control.stack_low; break;
            case 39: control.reserved[0] = 1; break;
            case 40: control.reserved[18] = 1; break;
            }
            const auto before = Snapshot(control);
            const bool valid = published ? IsNativeFirstExitCanonicalReceipt(control, fixture.seed, fixture.arm) :
                IsNativeFirstExitNormalReceipt(control, fixture.seed, fixture.arm);
            Check(state, "normal and canonical receipts reject stale identity partial writes and late failure data",
                !valid && Unchanged(control, before));
        }
        for (u32 index = 0; index < 15; ++index) {
            FirstExitFixture fixture;
            static_cast<void>(fixture.Start()); fixture.Normal(published);
            auto wrong = fixture.arm;
            switch (index) {
            case 0: wrong.binding.owner += 8; break;
            case 1: wrong.binding.vmcs += 0x1000; break;
            case 2: wrong.binding.root_frame += 16; break;
            case 3: ++wrong.binding.epoch; break;
            case 4: ++wrong.binding.attempt; break;
            case 5: ++wrong.binding.cpu; break;
            case 6: wrong.binding.cpu_count = 0; break;
            case 7: ++wrong.binding.work_generation; break;
            case 8: ++wrong.sequence; break;
            case 9: wrong.capture += 64; wrong.image += 64; break;
            case 10: wrong.image += 64; break;
            case 11: ++wrong.baseline; break;
            case 12: wrong.root_cr3 += 0x1000; break;
            case 13: wrong.root_cr4 ^= 1ULL << 18; break;
            case 14: wrong.binding.cpu_count = 65; break;
            }
            Check(state, "a valid receipt cannot be replayed with another launch authority",
                !(published ? IsNativeFirstExitCanonicalReceipt(fixture.control, fixture.seed, wrong) :
                    IsNativeFirstExitNormalReceipt(fixture.control, fixture.seed, wrong)));
        }
        for (u32 phase = 0; phase < 8; ++phase) {
            FirstExitFixture fixture;
            static_cast<void>(fixture.Start()); fixture.Normal(published);
            fixture.control.state = phase | kNativeFirstExitCancel;
            const bool valid = published ? IsNativeFirstExitCanonicalReceipt(fixture.control, fixture.seed, fixture.arm) :
                IsNativeFirstExitNormalReceipt(fixture.control, fixture.seed, fixture.arm);
            Check(state, "receipt authorization requires its exact completed phase even with a sticky cancel",
                valid == (phase == (published ? 4U : 3U)));
        }
    }
}

void CheckRearm(TestState& state) {
    for (const u32 phase : {1U, 2U, 3U, 4U, 5U, 6U, 7U}) {
        FirstExitFixture fixture;
        static_cast<void>(fixture.Start()); fixture.Normal(true, true);
        fixture.control.state = phase | kNativeFirstExitCancel;
        fixture.control.raw = (1ULL << 31) | 33; fixture.control.qualification = 9;
        fixture.control.valid = 3; fixture.control.host_ready = 1;
        const auto previous = fixture.arm;
        const auto before = Snapshot(fixture.control);
        ++fixture.arm.binding.epoch;
        Check(state, "a later epoch alone cannot erase an older attempt receipt",
            !fixture.Arm() && Unchanged(fixture.control, before));
        fixture.arm = previous; ++fixture.arm.binding.attempt;
        Check(state, "a later attempt alone cannot erase an older epoch receipt",
            !fixture.Arm() && Unchanged(fixture.control, before));
        ++fixture.arm.binding.epoch; ++fixture.arm.binding.work_generation;
        fixture.arm.sequence = 4;
        Check(state, "a separately authorized new Begin may arm only strictly later epoch and attempt",
            fixture.Arm() && fixture.control.epoch == 8 && fixture.control.attempt == 4 &&
            fixture.control.state == 1 && fixture.control.initial_revision == 8 && fixture.control.sequence == 4 &&
            fixture.control.raw == 0 && fixture.control.qualification == 0 && fixture.control.valid == 0 &&
            fixture.control.normal_receipt == 0 && fixture.control.canonical_revision == 0 &&
            fixture.control.canonical_fields == 0 && fixture.control.host_ready == 0 &&
            !IsNativeFirstExitCanonicalReceipt(fixture.control, fixture.seed, previous));
    }
    for (const u64 state_bits : {8ULL, 1ULL << 33, 1ULL << 63}) {
        FirstExitFixture fixture;
        static_cast<void>(fixture.Start()); fixture.control.state = state_bits;
        ++fixture.arm.binding.epoch; ++fixture.arm.binding.attempt;
        const auto before = Snapshot(fixture.control);
        Check(state, "new Begin authority does not silently repair an invalid async state",
            !fixture.Arm() && Unchanged(fixture.control, before));
    }
    FirstExitFixture fixture;
    static_cast<void>(fixture.Start()); fixture.control.epoch = ~u64{0}; fixture.control.attempt = ~u64{0};
    fixture.control.initial_revision = ~u64{0}; fixture.arm.binding.epoch = 1; fixture.arm.binding.attempt = 1;
    const auto before = Snapshot(fixture.control);
    Check(state, "epoch and attempt exhaustion cannot wrap into an older receipt",
        !fixture.Arm() && Unchanged(fixture.control, before));
}
void ProduceLate(FirstExitFixture& fixture, u64 raw = 0x80000021, u64 qualification = 0, bool cancelled = false) {
    auto& control = fixture.control;
    control.raw = raw; control.qualification = qualification;
    control.valid = kNativeFirstExitRawValid | kNativeFirstExitQualificationValid;
    control.host_ready = 1;
    control.state = static_cast<u64>(NativeFirstExitPhase::HostReady) | (cancelled ? kNativeFirstExitCancel : 0);
}

void CheckLateReceipts(TestState& state) {
    for (const u64 raw : {0x80000021ULL, 0x80000022ULL}) {
        for (const u64 qualification : {0ULL, 9ULL, ~u64{0}}) {
            for (const bool cancelled : {false, true}) {
                FirstExitFixture fixture;
                static_cast<void>(fixture.Start()); ProduceLate(fixture, raw, qualification, cancelled);
                const auto before = Snapshot(fixture.control);
                Check(state, "a bound host-ready late receipt preserves any defined qualification and sticky cancellation",
                    IsNativeFirstExitLateReceipt(fixture.control, fixture.seed, fixture.arm) &&
                    Unchanged(fixture.control, before) &&
                    !IsNativeFirstExitNormalReceipt(fixture.control, fixture.seed, fixture.arm) &&
                    !IsNativeFirstExitCanonicalReceipt(fixture.control, fixture.seed, fixture.arm));
            }
        }
    }
    u64 NativeFirstExitControl::* const prefix_members[] = {
        &NativeFirstExitControl::signature, &NativeFirstExitControl::owner, &NativeFirstExitControl::idtr,
        &NativeFirstExitControl::frame, &NativeFirstExitControl::stack, &NativeFirstExitControl::vmcs,
        &NativeFirstExitControl::sequence, &NativeFirstExitControl::epoch, &NativeFirstExitControl::attempt,
        &NativeFirstExitControl::capture, &NativeFirstExitControl::image, &NativeFirstExitControl::cpu,
        &NativeFirstExitControl::valid, &NativeFirstExitControl::first_rip, &NativeFirstExitControl::normal_rip,
        &NativeFirstExitControl::initial_revision, &NativeFirstExitControl::canonical_revision,
        &NativeFirstExitControl::canonical_fields, &NativeFirstExitControl::baseline, &NativeFirstExitControl::host_ready,
        &NativeFirstExitControl::normal_receipt, &NativeFirstExitControl::work_generation,
        &NativeFirstExitControl::root_cr3, &NativeFirstExitControl::root_cr4, &NativeFirstExitControl::stack_low
    };
    for (const auto member : prefix_members) {
        FirstExitFixture fixture;
        static_cast<void>(fixture.Start()); ProduceLate(fixture);
        ++(fixture.control.*member);
        const auto before = Snapshot(fixture.control);
        Check(state, "host readiness alone cannot authorize a stale binding or a contaminated canonical receipt",
            !IsNativeFirstExitLateReceipt(fixture.control, fixture.seed, fixture.arm) && Unchanged(fixture.control, before));
    }
    for (const u64 raw : {0ULL, 10ULL, 33ULL, 34ULL, 0x80000020ULL, 0x80000023ULL, 0x88000021ULL, 0x180000021ULL}) {
        FirstExitFixture fixture;
        static_cast<void>(fixture.Start()); ProduceLate(fixture, raw);
        Check(state, "late receipts require exact raw reasons 33 or 34 without extra reason flags",
            !IsNativeFirstExitLateReceipt(fixture.control, fixture.seed, fixture.arm));
    }
    for (u32 phase = 0; phase < 8; ++phase) {
        for (const bool cancelled : {false, true}) {
            FirstExitFixture fixture;
            static_cast<void>(fixture.Start()); ProduceLate(fixture);
            fixture.control.state = phase | (cancelled ? kNativeFirstExitCancel : 0);
            Check(state, "late observation and ordinary canonical publication cannot substitute for completed host readiness",
                IsNativeFirstExitLateReceipt(fixture.control, fixture.seed, fixture.arm) == (phase == 6));
        }
    }
    for (u32 index = 0; index < 26; ++index) {
        FirstExitFixture fixture;
        static_cast<void>(fixture.Start()); ProduceLate(fixture);
        if (index < 19) fixture.control.reserved[index] = 1;
        if (index == 19) --fixture.control.size;
        if (index == 20) ++fixture.control.version;
        if (index == 21) fixture.control.state |= 1ULL << 33;
        if (index == 22) fixture.control.state |= 1ULL << 63;
        if (index == 23) fixture.control.valid = kNativeFirstExitRawValid;
        if (index == 24) fixture.control.valid = kNativeFirstExitQualificationValid;
        if (index == 25) fixture.control.host_ready = 0;
        Check(state, "late receipts reject malformed headers reserved storage or missing qualification validity",
            !IsNativeFirstExitLateReceipt(fixture.control, fixture.seed, fixture.arm));
    }
    for (u32 index = 0; index < 15; ++index) {
        FirstExitFixture fixture;
        static_cast<void>(fixture.Start()); ProduceLate(fixture);
        auto wrong = fixture.arm;
        switch (index) {
        case 0: wrong.binding.owner += 8; break;
        case 1: wrong.binding.vmcs += 0x1000; break;
        case 2: wrong.binding.root_frame += 16; break;
        case 3: ++wrong.binding.epoch; break;
        case 4: ++wrong.binding.attempt; break;
        case 5: ++wrong.binding.cpu; break;
        case 6: wrong.binding.cpu_count = 0; break;
        case 7: ++wrong.binding.work_generation; break;
        case 8: ++wrong.sequence; break;
        case 9: wrong.capture += 64; wrong.image += 64; break;
        case 10: wrong.image += 64; break;
        case 11: ++wrong.baseline; break;
        case 12: wrong.root_cr3 += 0x1000; break;
        case 13: wrong.root_cr4 ^= 1ULL << 18; break;
        case 14: wrong.binding.cpu_count = 65; break;
        }
        Check(state, "late receipts remain bound to this CPU epoch attempt and source image",
            !IsNativeFirstExitLateReceipt(fixture.control, fixture.seed, wrong));
    }
}
} // namespace

void RunNativeFirstExitContract(TestState& state) {
    CheckPreparation(state);
    CheckInvalidSeeds(state);
    CheckInvalidArms(state);
    CheckBindingAndReceiptFailures(state);
    CheckRearm(state);
    CheckLateReceipts(state);
}
} // namespace knhv_tests
