#include "test_support.h"
#include "knhv_native_nmi_guard.h"
#include <array>

extern "C" knhv::u32 HvTestGuardEvent(knhv::NativeVmEntryControl*, knhv::u32 event);
extern "C" bool HvTestRootNmiLatch(knhv::NativeRootNmiControl*, knhv::u64*);
extern "C" knhv::u64 HvTestGuardGpFixup(knhv::u64*, const knhv::u64*, knhv::u64*);
extern "C" void HvRootReadMsrInstruction();
extern "C" bool HvRootReadMsrFailure();
extern "C" void HvRootWriteTscAuxInstruction();
extern "C" bool HvRootWriteTscAuxFailure();

namespace knhv_tests {
namespace {
using namespace knhv;
using Phase = NativeNmiGuardPhase;
struct Fixture {
    alignas(4096) std::array<u8, kNativeHostIdtBytes> idt{};
    NativeVmEntryControl& entry;
    NativeRootNmiControl& capture;
    NativeNmiDelivery& delivery;
    NativeNmiGuard& guard;
    NativeNmiGuardBinding id;
    bool ready = false;
    Fixture() : entry(*new (idt.data() + kNativeVmEntryOffset) NativeVmEntryControl{}),
        capture(*new (idt.data() + kNativeRootNmiOffset) NativeRootNmiControl{}),
        delivery(*new (idt.data() + kNativeNmiDeliveryOffset) NativeNmiDelivery{}),
        guard(*new (idt.data() + kNativeNmiGuardOffset) NativeNmiGuard{}),
        id{0x8000, reinterpret_cast<u64>(idt.data()), 0x4000, 0x2000, 3} {
        ready = InitializeNativeVmEntryControl(entry, id.owner, id.vmcs01) &&
            InitializeNativeRootNmiControl(capture, id.owner, id.idt, id.cpu) &&
            InitializeNativeNmiDelivery(delivery, {id.owner, id.idt, id.vmcs01, id.frame, id.cpu, 0});
    }
    bool Initialize() { return ready && InitializeNativeNmiGuard(guard, id); }
    bool Active(Phase phase) {
        if (!Initialize()) return false;
        entry.sequence = 7;
        guard.capability_generation = 1; guard.sequence = entry.sequence; guard.attempt = 11;
        guard.async_state = static_cast<u32>(phase);
        return true;
    }
    u32 Event(u32 event) {
        std::array<u64, 4> output{};
        if (event == 1 && !HvTestRootNmiLatch(&capture, output.data())) return 0;
        return HvTestGuardEvent(&entry, event);
    }
    bool Release() const { return CanReleaseNativeNmiGuard(guard, id); }
};
std::array<u8, sizeof(NativeNmiGuard)> Snapshot(const NativeNmiGuard& guard) {
    std::array<u8, sizeof(NativeNmiGuard)> bytes{};
    const auto* source = reinterpret_cast<const volatile u8*>(&guard);
    for (std::size_t index = 0; index < bytes.size(); ++index) bytes[index] = source[index];
    return bytes;
}

void InitializationAndRelease(TestState& test) {
    Fixture f;
    Check(test, "an untouched unpublished guard can be reclaimed during allocation rollback", f.ready && f.Release());
    Check(test, "a published guard is independently initialized at its actual IDT address",
        f.Initialize() && IsNativeNmiGuardIdle(f.guard, f.id) && f.Release());
    const auto before = Snapshot(f.guard);
    Check(test, "initialization cannot reset an already published guard",
        !InitializeNativeNmiGuard(f.guard, f.id) && Snapshot(f.guard) == before);
    f.guard.attempt = ~u64{0};
    Check(test, "an idle historical attempt is retained without manufacturing active proof",
        IsNativeNmiGuardIdle(f.guard, f.id) && f.Release() && f.Event(1) == 1 && f.guard.attempt == ~u64{0});
    for (u32 offset = 0x40; offset < sizeof(NativeNmiGuard); offset += 8) {
        if (offset == 0x50) continue;
        Fixture dirty;
        const bool ready = dirty.Initialize();
        auto* bytes = reinterpret_cast<u8*>(&dirty.guard);
        bytes[offset] = 1;
        Check(test, "idle cannot hide a partial snapshot receipt or in-flight write prefix",
            ready && !dirty.Release() && dirty.Event(1) == 0);
    }
    Fixture virgin;
    Fixture pending;
    Check(test, "an Idle guard preserves the normal Pending02 NMI and GP dispatch contract",
        pending.Initialize() && ArmNativeVmEntryControl(pending.entry, 0x3000, 0x3000, 9, false) &&
        pending.Event(1) == 1 && pending.Event(2) == 1 && pending.capture.pending == 1 &&
        pending.entry.phase == NativeVmEntryPhase::Pending02 && pending.entry.sequence == 9 &&
        pending.entry.expected_vmcs == 0x3000 && pending.guard.async_state == 0);
    Check(test, "an uninitialized guard cannot be used by a published private ISR",
        virgin.Event(1) == 0 && virgin.guard.signature == 0);
}

void StickyCancellation(TestState& test) {
    for (const auto phase : {Phase::Preparing, Phase::Restoring}) {
        Fixture partial;
        const bool ready = partial.Initialize();
        partial.entry.sequence = 7;
        partial.guard.async_state = static_cast<u32>(phase);
        Check(test, "preparation and rollback may cancel before dynamic generation and snapshot publication is complete",
            ready && partial.Event(1) == 2 && partial.Event(2) == 2 && partial.guard.Phase() == phase &&
            partial.guard.Cancel() == 3 && partial.capture.pending == 1 && !partial.Release());
    }
    for (const auto phase : {Phase::Preparing, Phase::Armed, Phase::Confirmed, Phase::Restoring}) {
        Fixture f;
        const bool ready = f.Active(phase);
        f.guard.started = 3; f.guard.verified = 1; f.guard.restore_started = 1; f.guard.restore_verified = 1;
        f.guard.original.rflags = 0x10202; f.guard.origin_rip = 0x1000;
        const auto original = Snapshot(f.guard);
        Check(test, "a real shared NMI latch cancels each pre-commit guard phase without normal VMX entry work",
            ready && f.Event(1) == 2 && f.guard.Cancel() == 1 && f.guard.Phase() == phase && f.capture.pending == 1 && !f.Release());
        Check(test, "GP poison and repeated NMIs accumulate cancellation without clearing pending or changing phase",
            f.Event(2) == 2 && f.Event(1) == 2 && f.guard.Cancel() == 3 && f.guard.Phase() == phase && f.capture.pending == 1);
        auto after = Snapshot(f.guard);
        after[offsetof(NativeNmiGuard, async_state) + 4] = 0;
        Check(test, "asynchronous hooks preserve origin snapshots write journals and diagnostics", after == original);
    }
    for (const auto phase : {Phase::Committing, Phase::Returned, Phase::Failed, static_cast<Phase>(8), static_cast<Phase>(~0U)}) {
        Fixture f;
        const bool ready = f.Active(phase);
        Check(test, "committed failed returned or unknown guards cannot take an ISR recovery IRET",
            ready && f.Event(1) == 0 && f.Event(2) == 0 && f.guard.Phase() == phase && f.capture.pending == 1 && !f.Release());
    }
    for (u32 which = 0; which < 5; ++which) {
        Fixture f;
        const bool ready = f.Active(Phase::Armed);
        if (which == 0) f.guard.started = kNativeNmiGuardFieldMask + 1;
        else if (which == 1) f.guard.verified = 1;
        else if (which == 2) f.guard.restore_started = 1;
        else if (which == 3) { f.guard.started = 1; f.guard.restore_verified = 1; }
        else ++f.guard.sequence;
        Check(test, "invalid field masks or a mismatched sequence cannot enter the cancellable recovery path",
            ready && f.Event(1) == 0 && f.guard.Phase() == Phase::Armed && f.capture.pending == 1);
    }
}

void IdentityFailures(TestState& test) {
    for (u32 field = 0; field < 18; ++field) {
        Fixture f;
        const bool ready = f.Initialize();
        if (field == 0) ++f.guard.signature;
        else if (field == 1) --f.guard.size;
        else if (field == 2) ++f.guard.version;
        else if (field == 3) f.guard.owner += 8;
        else if (field == 4) f.guard.idt += 8;
        else if (field == 5) f.guard.frame += 64;
        else if (field == 6) f.guard.vmcs01 += 4096;
        else if (field == 7) ++f.guard.cpu;
        else if (field == 8) f.guard.async_state = 4ULL << 32;
        else if (field == 9) f.guard.status = 1;
        else if (field == 10) ++f.entry.signature;
        else if (field == 11) ++f.capture.cpu;
        else if (field == 12) ++f.delivery.signature;
        else if (field == 13) f.delivery.frame += 64;
        else if (field == 14) f.delivery.owner += 8;
        else if (field == 15) f.delivery.vmcs01 += 4096;
        else if (field == 16) ++f.delivery.cpu;
        else f.capture.owner += 8;
        Check(test, "guard events reject damaged owner CPU header frame and adjacent identity records",
            ready && f.Event(1) == 0 && f.Event(2) == 0);
    }
    Fixture f;
    const bool ready = f.Initialize();
    auto wrong = f.id; wrong.frame += 64;
    Check(test, "a release permit cannot transfer to another guard allocation or stack frame",
        ready && !CanReleaseNativeNmiGuard(f.guard, wrong) &&
        HvTestGuardEvent(reinterpret_cast<NativeVmEntryControl*>(reinterpret_cast<u8*>(&f.entry) + 8), 2) == 0);
}

void GpRegisterAndFrameContract(TestState& test) {
    std::array<u64, 15> input{}, output{};
    for (u32 index = 0; index < input.size(); ++index) input[index] = 0xA123000000000000ULL + index * 0x1037U;
    for (const bool write : {false, true}) {
        const u64 instruction = write ? reinterpret_cast<u64>(&HvRootWriteTscAuxInstruction) : reinterpret_cast<u64>(&HvRootReadMsrInstruction);
        const u64 continuation = write ? reinterpret_cast<u64>(&HvRootWriteTscAuxFailure) : reinterpret_cast<u64>(&HvRootReadMsrFailure);
        for (u32 stage = 0; stage <= 7; ++stage) {
            Fixture f;
            const auto phase = static_cast<Phase>(stage);
            const bool ready = stage == 0 ? f.Initialize() : f.Active(phase);
            std::array<u64, 6> frame{0, instruction, 0x10, 0x10303, reinterpret_cast<u64>(&f.entry), 0x18};
            auto expected = frame; expected[1] = continuation;
            const auto result = HvTestGuardGpFixup(frame.data(), input.data(), output.data());
            Check(test, "both whitelisted GP probes preserve fifteen GPRs and the exact hardware frame through the production guard adapter",
                ready && result == (stage <= 4 ? 1U : 2U) && frame == expected && output == input &&
                f.guard.Phase() == phase && f.guard.Cancel() == (stage == 0 ? 0U : 2U) && f.capture.pending == 0);
        }
    }
    for (const auto phase : {Phase::Idle, Phase::Preparing, Phase::Committing}) {
        Fixture f;
        const bool ready = phase == Phase::Idle ? f.Initialize() : f.Active(phase);
        std::array<u64, 6> frame{0, reinterpret_cast<u64>(&HvRootReadMsrInstruction) + 1, 0x10, 0x202,
            reinterpret_cast<u64>(&f.entry), 0x18};
        const auto original = frame;
        Check(test, "a non-whitelisted GP keeps its fatal route while post-commit faults cannot reach VMX diagnostics",
            ready && HvTestGuardGpFixup(frame.data(), input.data(), output.data()) == (phase == Phase::Committing ? 2U : 0U) &&
            frame == original && input == output);
    }
}
}  // namespace

void RunNativeNmiGuardContract(const fs::path& root, TestState& test) {
    InitializationAndRelease(test); StickyCancellation(test); IdentityFailures(test); GpRegisterAndFrameContract(test);
    const auto source = ReadText(root / "src/asm/native_nmi_guard.inc", test);
    const auto entry = ReadText(root / "src/asm/vmx_entry.asm", test);
    Check(test, "the actual asynchronous guard protocol has no VMCS or entry instructions even in Idle",
        !Contains(source, "vmread") && !Contains(source, "vmwrite") && !Contains(source, "vmptrst") &&
        !Contains(source, "vmresume") && Contains(source, "lock or dword ptr"));
    Check(test, "recognized and fatal GP routes both pass the shared guard check before an IRET or VMX diagnostics",
        ContainsInOrder(entry, {"hvHostGpFatal:", "NATIVE_POISON_GUARD_GP", "push 13", "hvHostMsrRecovered:",
            "NATIVE_POISON_GUARD_GP", "iretq", "hvHostGpGuardBlocked:", "hlt"}));
}
}  // namespace knhv_tests
